"""LAB_ONLY private probes of effect ownership, not a Windows NDIS proof.

The native send uses the exact owner. A temporary control copy forces its
post-commit snapshot solely to probe typed effects with the fixture owner.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import sys

root = Path(__file__).resolve().parent.parent
source = (root / "ndis_skeleton.c").read_text(encoding="utf-8")
control = (root / "kvp_control_device_lab.c").read_text(encoding="utf-8")
assert control.count("KvpControlDataArmedTrial(file));") == 1
assert control.count("*deferred_tx=effect; /* unique storage, retained through IRP completion */") == 1
assert source.count("            tx_ready = (BOOLEAN)(!adapter->stopping && !adapter->removed);") >= 1

def extract(name):
    found, = re.finditer(r"(?m)^(?:static\s+)?(?:VOID|ULONG64|BOOLEAN|NDIS_STATUS) " + name + r"\s*\(", source)
    brace = source.index("{", found.end())
    depth = 0
    for pos in range(brace, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if depth == 0:
            return source[found.start():pos + 1]
    raise RuntimeError(name)

bridges = ["KvpDriverTrialLeasePoll", "KvpDriverTrialPrepareLinkOwner", "KvpDriverTrialCommitPrepared", "KvpDriverTrialPumpHeartbeat", "KvpDriverTrialRenewPrepared",
           "KvpDriverTrialSessionRevoked", "KvpDriverTrialLinkRevocationDrained",
           "KvpDriverTrialEffectAcquireLocked", "KvpDriverTrialEffectCurrentLocked",
           "KvpDriverTrialEffectRelease", "KvpDriverTrialEffectDispose",
           "KvpAdapterCandidateWorkAcquire", "KvpAdapterCandidateWorkFinish",
           "KvpAdapterCandidatePurge", "KvpAdapterCandidatePauseComplete"]
with tempfile.TemporaryDirectory(prefix="kvp-effect-producers-") as temp:
    folder = Path(temp)
    (folder / "link_owner_tuple_bridge.inc").write_text(
        '#define g_instances registry\n#include "ndis_adapter_trial_lab.inc"\n' +
        "\n\n".join(extract(n) for n in bridges) + "\n#undef g_instances\n", encoding="utf-8")
    native = extract("KvpSend").replace("VOID KvpSend(", "VOID KvpSendEffectProbe(", 1)
    (folder / "effect_native_probe.inc").write_text(
        native+"\n", encoding="utf-8")
    (folder / "effect_control_probe.inc").write_text(
        "#ifdef KVP_TEST_PUBLIC_CLOSED\n"+control+"\n#else\n"+
        control.replace("KvpControlDataArmedTrial(file));", "TRUE); /* TEST ONLY */")
               .replace("*deferred_tx=effect; /* unique storage, retained through IRP completion */",
                        "*deferred_tx=effect; /* unique storage, retained through IRP completion */\n                        KvpTestTxAfterAcquire();")
               .replace("static BOOLEAN KvpControlDataArmedTrial(",
                        "static __attribute__((unused)) BOOLEAN KvpControlDataArmedTrial(")+
        "\n#endif\n", encoding="utf-8")
    sources = ["ndis_link_owner_trial_lab.c", "kvp_session_state_lab.c", "kvp_session_lease_lab.c",
               "kvp_file_binding_lab.c", "kvp_instance_registry_lab.c", "ndis_queue_lab.c",
               "kvp_rx_retirement_lab.c", "ndis_rx_detached_lab.c", "ndis_rx_worker_lab.c",
               "ndis_receive_lab.c", "ndis_oid_lab.c", "ndis_send_lab.c", "ndis_data_candidate_lab.c",
               "kvp_caps_lab.c", "kvp_ipc_contract_lab.c", "kvp_readiness_contract_trial_lab.c",
               "tests/trial_effect_producers_test.c"]
    exe = folder / "test"
    compile_args=["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-multichar", "-pthread",
                    "-fsanitize=address,undefined", "-DKVP_STUB_RX=1", "-DKVP_STUB_FAILURE_INJECTION=1",
                    "-DKVP_LAB_DATA_CANDIDATE=1", "-DKVP_LAB_CANDIDATE_ISOLATED=1", "-DKVP_LAB_REALDATA_TRIAL=1",
                    "-I", str(root / "tests/trial_effect_stubs"), "-I", str(root), "-I", str(folder),
                    *[str(root / s) for s in sources], "-o", str(exe)]
    subprocess.run(compile_args+['-DKVP_TEST_PUBLIC_CLOSED=1'],check=True,timeout=30)
    subprocess.run([str(exe),"closed"],check=True,timeout=15)
    subprocess.run(compile_args,check=True,timeout=30)
    for case in sys.argv[1:] or ("tx", "txpull", "renew-tx-queued", "renew-tx-race", "renew-flow-12", "renew-rx-pending", "renew-rx-old-deadline", "renew-rx-expire", "renew-rx-pause", "renew-rx-revoke", "renew-rx-cleanup", "renew-effect-identity", "rx", "rx-close", "rx-expire", "rx-pause", "rx-revoke", "rx-alloc", "rx-item", "release", "current-expiry-cleanup", "current-rollback-cleanup", "rx-order"):
        subprocess.run([str(exe), case], check=True, timeout=15)
