#!/usr/bin/env python3
"""LAB_ONLY: C parser at a pinned Git commit consumes the .NET encoder vector."""
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[3]
commit = "572a00b3eae97eb5f9bc478d480680e4a2f163bf"
compiler = Path(os.environ["TEMP"]) / "kermaria-llvm-mingw/llvm-mingw-20261020-ucrt-x86_64/bin/clang.exe"
if not compiler.is_file():
    raise SystemExit("clang LLVM-MinGW de laboratoire introuvable")
with tempfile.TemporaryDirectory(prefix="kvp-kvl1-cross-") as name:
    temp = Path(name)
    for file in ("kvp_readiness_contract_trial_lab.c", "kvp_readiness_contract_trial_lab.h"):
        data = subprocess.check_output(["git", "show", f"{commit}:windows/driver/{file}"], cwd=root)
        (temp / file).write_bytes(data)
        print(f"SOURCE {file} sha256={hashlib.sha256(data).hexdigest()}", flush=True)
    (temp / "kvp_ndis.h").write_text('''#include <string.h>
typedef unsigned char UCHAR; typedef unsigned long ULONG; typedef unsigned long long ULONG64;
typedef void VOID;
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define NdisMoveMemory(d,s,n) memmove((d),(s),(n))
''')
    (temp / "cross.c").write_text('''#include "kvp_readiness_contract_trial_lab.h"
#include <stdio.h>
int main(int argc,char **argv) {
  UCHAR b[72]; KVP_READINESS_REQUEST_TRIAL_LAB r; FILE *f; int i;
  if(argc!=2 || !(f=fopen(argv[1],"rb"))) return 2;
  if(fread(b,1,72,f)!=72 || fgetc(f)!=EOF) return 3;
  fclose(f);
  if(!KvpReadinessParseTrialV1(b,72,&r) || r.luid!=0x0102030405060708ULL ||
     r.instance_generation!=2 || r.availability_epoch!=3) return 4;
  for(i=0;i<16;i++) if(r.lease_nonce[i]!=i+1 || r.kvp3_session_id[i]!=i+17) return 5;
  b[64]=3; if(KvpReadinessParseTrialV1(b,72,&r)) return 6;
  b[64]=7; b[71]=1; if(KvpReadinessParseTrialV1(b,72,&r)) return 7;
  puts("PASS parser C: vecteur .NET et refus flags/reserves"); return 0;
}
''')
    exe = temp / "cross.exe"
    subprocess.run([str(compiler), "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(temp),
                    str(temp / "kvp_readiness_contract_trial_lab.c"), str(temp / "cross.c"), "-o", str(exe)], check=True)
    env = os.environ.copy(); env["KVPN_LAB_KVL1_VECTOR_PATH"] = str(temp / "vector.bin")
    subprocess.run(["dotnet", "run", "--project", str(root / "windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj"),
                    "-c", "Release", "--", "--phase10-contract-03"], cwd=root, env=env, check=True)
    subprocess.run([str(exe), str(temp / "vector.bin")], check=True)
