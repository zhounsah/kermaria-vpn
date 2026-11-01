"""Extract candidate lifetime callbacks, link actual RX copy with fake NDIS."""
from pathlib import Path
import hashlib
import re
import subprocess
import tempfile

root=Path(__file__).resolve().parent.parent
path=root/"ndis_skeleton.c"; source=path.read_text(encoding="utf-8"); chunks=[]
for name in ("KvpAdapterCandidateWorkAcquire","KvpAdapterCandidateWorkFinish",
             "KvpAdapterCandidateRxAcquire","KvpAdapterCandidateRxFinish",
             "KvpAdapterCandidatePauseComplete","KvpDrainSends","KvpPause"):
    matches=list(re.finditer(r"(?m)^(?:static\s+)?(?:VOID|NDIS_STATUS|BOOLEAN)\s+"+name+r"\s*\(",source))
    if len(matches)!=1: raise SystemExit(f"Expected one definition: {name}")
    start=matches[0].start(); brace=source.index("{",matches[0].end()); depth=0
    for pos in range(brace,len(source)):
        depth+=(source[pos]=="{")-(source[pos]=="}")
        if not depth: chunks.append(source[start:pos+1]); break
    else: raise SystemExit(f"Unclosed body: {name}")
with tempfile.TemporaryDirectory(prefix="kvp-rx-ticket-") as temp:
    directory=Path(temp); (directory/"adversarial_rx_ticket_extracted.inc").write_text("\n\n".join(chunks),encoding="utf-8")
    exe=directory/"test"
    subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-Wno-unused-function","-Wno-multichar","-pthread",
                    "-fsanitize=address,undefined","-DKVP_STUB_RX","-DKVP_LAB_DATA_CANDIDATE=1","-DKVP_LAB_CANDIDATE_ISOLATED=1",
                    "-I",str(directory),"-I",str(root/"tests"/"ownership_data_stubs"),"-I",str(root),
                    str(root/"ndis_queue_lab.c"),str(root/"ndis_receive_lab.c"),str(root/"tests"/"adversarial_rx_ticket_test.c"),
                    "-o",str(exe)],check=True,timeout=20)
    subprocess.run([str(exe)],check=True,timeout=10)
print("SHA-256 ndis_skeleton.c:",hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)
