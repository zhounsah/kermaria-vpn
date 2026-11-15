"""Compile real candidate bridges with fake NDIS; never a Windows qualification."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
build = root.parent.parent / "logs.build" / "perf-v2"
build.mkdir(parents=True, exist_ok=True)
source = (root / "ndis_skeleton.c").read_text(encoding="utf-8")
names = ["KvpDriverTrialLeasePoll", "KvpDriverTrialPrepareLinkOwner",
         "KvpDriverTrialCommitPrepared", "KvpDriverTrialPumpHeartbeat",
         "KvpDriverTrialRenewPrepared", "KvpDriverTrialSessionRevoked",
         "KvpDriverTrialLinkRevocationDrained", "KvpDriverTrialEffectAcquireLocked",
         "KvpDriverTrialEffectCurrentLocked", "KvpDriverTrialEffectRelease",
         "KvpDriverTrialEffectDispose", "KvpAdapterCandidateWorkAcquire",
         "KvpAdapterCandidateWorkFinish", "KvpAdapterCandidatePauseComplete"]
def extract(name):
    match, = re.finditer(r"(?m)^(?:static\s+)?(?:VOID|ULONG64|BOOLEAN|NDIS_STATUS) " + name + r"\s*\(", source)
    start = source.index("{", match.end())
    depth = 0
    for pos in range(start, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if not depth:
            return source[match.start():pos + 1]
    raise RuntimeError(name)
with tempfile.TemporaryDirectory(prefix="rx-batch-", dir=build) as temp:
    temp = Path(temp)
    os.environ["TMPDIR"] = str(temp)
    (temp / "link_owner_tuple_bridge.inc").write_text(
        '#define g_instances registry\n#include "ndis_adapter_trial_lab.inc"\n' +
        "\n".join(map(extract, names)) + "\n#undef g_instances\n", encoding="utf-8")
    sources = ["ndis_link_owner_trial_lab.c", "kvp_session_state_lab.c", "kvp_session_lease_lab.c",
               "kvp_file_binding_lab.c", "kvp_instance_registry_lab.c", "ndis_queue_lab.c",
               "kvp_rx_retirement_lab.c", "ndis_rx_detached_lab.c", "ndis_data_candidate_lab.c",
               "ndis_rx_batch_lab.c", "ndis_oid_lab.c", "tests/rx_batch_integration_test.c"]
    exe = temp / "test"
    args = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
            "-Wno-unused-function", "-Wno-unused-variable", "-pthread", "-fsanitize=address,undefined",
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-DLONG=int", "-DKVP_STUB_RX=1",
            "-DKVP_STUB_FAILURE_INJECTION=1", "-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_CANDIDATE_ISOLATED=1",
            "-DKVP_LAB_REALDATA_TRIAL=1", "-DKVP_DATA_V2=1", "-I", str(root / "tests/rx_batch_stubs"),
            "-I", str(root), "-I", str(temp), *[str(root / s) for s in sources], "-o", str(exe)]
    subprocess.run(args, check=True, timeout=45)
    subprocess.run([str(exe)], check=True, timeout=15)
