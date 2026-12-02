"""Prepare an explicit list of regenerable outputs. Does not delete anything."""
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess

out = Path(__file__).resolve().parent
root = out.parents[2]
inventory = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
groups = inventory["groups"]
protected = [".git", "Releases", "docs", "graphify-out", ".codex/archives",
             ".codex/managed-router-work-20261130", ".codex/native-engine-20261117",
             ".codex/builds/ssl-p0-20261202-evidence", ".codex/builds/site-ipsec-20261201",
             ".codex/c112", ".codex/c113"]
generated = {"build-admin", "build-api", "build-host", "build-msi-maintenance",
             "build-native-gateway", "build-native-gateway-probe", "build-setup",
             "dotnet-home", "msi-maintenance", "payload", "tmp", "wwwroot", "verify"}
tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
tracked = [p.replace("\\", "/").casefold() for p in tracked if p]
plan = []
for path, item in groups.items():
    rel = Path(path).as_posix()
    parts = rel.split("/")
    reason = None
    if rel == "target/debug":
        reason = "Cargo debug cache; parent CACHEDIR.TAG verified; no active process"
    elif len(parts) == 3 and parts[0] == ".codex" and re.fullmatch(r"server-1\.0\.[0-9]+-recette-[0-9a-f]+", parts[1]) and parts[2] in generated:
        reason = "Historical MSI generated output; root MSI/provenance retained"
    elif len(parts) == 3 and parts[0] == ".codex" and parts[1].startswith("g8-server-") and parts[2] == "cargo":
        reason = "Historical Cargo build cache; source/fixtures/archive retained"
    elif len(parts) == 4 and parts[:2] == [".codex", "builds"] and (parts[2] == "ssl-p0-20261202-server-1.0.50" or re.fullmatch(r"ssl-p0-msi-transaction-server-1\.0\.(51|52|53|54)", parts[2])) and parts[3] in generated:
        reason = "Historical P0 MSI generated output; root MSI/provenance and evidence retained"
    if reason is None:
        continue
    lower = rel.casefold()
    assert not any(lower == p.casefold() or lower.startswith(p.casefold()+"/") or p.casefold().startswith(lower+"/") for p in protected), rel
    assert not any(p == lower or p.startswith(lower+"/") for p in tracked), rel
    assert not any(p.replace("\\", "/").casefold() == lower or p.replace("\\", "/").casefold().startswith(lower+"/") for p in inventory["reparse"]), rel
    absolute = (root / rel).resolve(strict=True)
    absolute.relative_to(root.resolve())
    plan.append({"relative": rel, "absolute": str(absolute), "reason": reason, **item})
plan.sort(key=lambda p: p["bytes"], reverse=True)
modified = subprocess.check_output(["git", "diff", "--name-only", "-z"], cwd=root).decode().split("\0")
modified_hashes = {p: hashlib.sha256((root/p).read_bytes()).hexdigest() for p in modified if p and (root/p).is_file()}
release_files = {str(p.relative_to(root)): {"bytes":p.stat().st_size,"mtime_ns":p.stat().st_mtime_ns} for p in (root/"Releases").rglob("*") if p.is_file()}
result = {"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(), "root":str(root),
          "protected": protected, "candidate_bytes":sum(p["bytes"] for p in plan),
          "candidate_files":sum(p["files"] for p in plan), "candidates":plan,
          "modified_file_hashes":modified_hashes, "release_files":release_files}
(out / "allowlist.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
digest = hashlib.sha256((out / "allowlist.json").read_bytes()).hexdigest()
print(json.dumps({"directories":len(plan),"logical_bytes":result["candidate_bytes"],"GB":result["candidate_bytes"]/1e9,"GiB":result["candidate_bytes"]/2**30,"files":result["candidate_files"],"allowlist_sha256":digest,"protected_release_files":len(release_files)},indent=2))
