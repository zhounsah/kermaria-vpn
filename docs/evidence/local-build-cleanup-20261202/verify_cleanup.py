"""Verify actual deletion journal, protected files and observed free-space gain."""
import datetime
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

out = Path(__file__).resolve().parent
root = out.parents[2]
plan = json.loads((out / "allowlist.json").read_text())
baseline = json.loads((out / "baseline.json").read_text())
events = [json.loads(line) for line in (out / "deletions.jsonl").read_text(encoding="utf-8-sig").splitlines() if line.strip()]
deleted = [e for e in events if e.get("status") == "deleted"]
expected = {p["absolute"]:p for p in plan["candidates"]}
unexpected = [e["path"] for e in deleted if e["path"] not in expected]
duplicates = len(deleted) - len({e["path"] for e in deleted})
still_present = [e["path"] for e in deleted if Path(e["path"]).exists()]
missing_protected = [p for p in plan["protected"] if not (root/p).exists()]
modified_mismatches = [p for p,h in plan["modified_file_hashes"].items() if not (root/p).is_file() or hashlib.sha256((root/p).read_bytes()).hexdigest() != h]
release_current = {str(p.relative_to(root)):{"bytes":p.stat().st_size,"mtime_ns":p.stat().st_mtime_ns} for p in (root/"Releases").rglob("*") if p.is_file()}
release_mismatches = [p for p,meta in plan["release_files"].items() if release_current.get(p) != meta]
free = shutil.disk_usage(root).free
result = {"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
          "deleted_directories":len(deleted), "deleted_files":sum(e["files"] for e in deleted),
          "deleted_logical_bytes":sum(e["logical_bytes"] for e in deleted),
          "initial_free_bytes":baseline["disk"]["free"], "final_free_bytes":free,
          "net_free_gain_bytes":free-baseline["disk"]["free"],
          "GB_reclaimed":(free-baseline["disk"]["free"])/1e9,
          "GiB_reclaimed":(free-baseline["disk"]["free"])/2**30,
          "unexpected_deleted_paths":unexpected, "duplicate_deleted_entries":duplicates,
          "deleted_paths_still_present":still_present, "missing_protected_paths":missing_protected,
          "modified_file_mismatches":modified_mismatches, "release_file_mismatches":release_mismatches,
          "preserved_release_files":len(plan["release_files"]),
          "remaining_candidates":len(plan["candidates"])-len(deleted),
          "git_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=root).decode().strip(),
          "git_status":subprocess.check_output(["git","status","--short"],cwd=root).decode(),
          "worktrees":subprocess.check_output(["git","worktree","list","--porcelain"],cwd=root).decode()}
(out / "verification.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps({k:v for k,v in result.items() if k not in ("git_status","worktrees")},indent=2))
assert not (unexpected or duplicates or still_present or missing_protected or modified_mismatches or release_mismatches), "Verification mismatch"
