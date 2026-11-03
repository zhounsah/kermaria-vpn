"""LAB_ONLY: two new hypotheses for staged tuples and typed effect ownership."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source = (root / "ndis_skeleton.c").read_text(encoding="utf-8")
# The new preparation transaction is deliberately not reachable from KVL1:
# denied/replayed user requests cannot even allocate a preparation number.
assert "KvpDataCandidatePrepareReadinessTrial(" not in (root / "kvp_control_device_lab.c").read_text(encoding="utf-8")
chunks = []
for name in ("KvpDriverTrialLeasePoll", "KvpDriverTrialPrepareLinkOwner", "KvpDriverTrialCommitPrepared", "KvpDriverTrialRenewPrepared", "KvpDriverTrialSessionRevoked",
             "KvpDriverTrialEffectAcquireLocked", "KvpDriverTrialEffectCurrentLocked", "KvpDriverTrialEffectRelease", "KvpDriverTrialEffectDispose"):
    match, = re.finditer(r"(?m)^(?:VOID|ULONG64|BOOLEAN|NDIS_STATUS) " + name + r"\s*\(", source)
    brace = source.index("{", match.end())
    depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if depth == 0:
            chunks.append(source[match.start():pos + 1])
            break
    else:
        raise RuntimeError("Unclosed " + name)
with tempfile.TemporaryDirectory(prefix="kvp-owner-tuple-") as temp:
    folder = Path(temp)
    (folder / "link_owner_tuple_bridge.inc").write_text(
        "#define g_instances registry\n" + "\n\n".join(chunks) + "\n#undef g_instances\n", encoding="utf-8")
    exe = folder / "test"
    sources = ["ndis_link_owner_trial_lab.c", "kvp_session_state_lab.c",
               "kvp_session_lease_lab.c", "kvp_file_binding_lab.c",
               "kvp_instance_registry_lab.c", "ndis_queue_lab.c",
               "kvp_rx_retirement_lab.c", "ndis_rx_detached_lab.c", "tests/link_owner_tuple_test.c"]
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
                    "-pthread", "-fsanitize=address,undefined", "-DKVP_STUB_RX=1", "-DKVP_LINK_COMMIT_TEST_HOOK=1",
                    "-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_CANDIDATE_ISOLATED=1",
                    "-DKVP_LAB_REALDATA_TRIAL=1", "-I", str(root / "tests/link_session_stubs"),
                    "-I", str(root), "-I", str(folder), *[str(root / s) for s in sources],
                    "-o", str(exe)], check=True, timeout=30)
    for scenario in ("transaction", "effects", "owner-commit", "pump-expiry", "renewal-barrier", "renewal-revoke",
                     "idle-expiry", "idle-rollback", "commit-expiry", "commit-rollback",
                     "commit-concurrent", "commit-revoke", "commit-mismatch", "commit-visible"):
        subprocess.run([str(exe), scenario], check=True, timeout=10)
