"""Read-only inventory; no traversal of Windows reparse points, no deletion."""
import collections
import ctypes
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

root = Path(__file__).resolve().parents[3]
out = Path(__file__).resolve().parent
tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
worktrees = subprocess.check_output(["git", "worktree", "list", "--porcelain"], cwd=root).decode()
baseline = {
    "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "root": str(root), "disk": dict(zip(("total", "used", "free"), shutil.disk_usage(root))),
    "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root).decode().strip(),
    "status": subprocess.check_output(["git", "status", "--short"], cwd=root).decode(),
    "worktrees": worktrees,
}
(out / "baseline.json").write_text(json.dumps(baseline, indent=2), encoding="utf-8")
groups = collections.defaultdict(lambda: {"bytes": 0, "files": 0, "latest_mtime": 0})
reparse = []
errors = []
all_dirs = []
stack = [root]
while stack:
    directory = stack.pop()
    rel_dir = directory.relative_to(root)
    if rel_dir.parts and rel_dir.parts[0] == ".git":
        continue
    all_dirs.append(str(rel_dir))
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                try:
                    s = entry.stat(follow_symlinks=False)
                    path = Path(entry.path)
                    rel = path.relative_to(root)
                    if getattr(s, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                        reparse.append(str(rel))
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(path)
                    elif entry.is_file(follow_symlinks=False):
                        parts = rel.parts[:-1]
                        for depth in range(1, min(len(parts), 4) + 1):
                            key = str(Path(*parts[:depth]))
                            g = groups[key]
                            g["bytes"] += s.st_size
                            g["files"] += 1
                            g["latest_mtime"] = max(g["latest_mtime"], s.st_mtime)
                except OSError as exc:
                    errors.append({"path": entry.path, "error": str(exc)})
    except OSError as exc:
        errors.append({"path": str(directory), "error": str(exc)})

result = {"utc": baseline["utc"], "groups": groups, "reparse": reparse, "errors": errors}
(out / "inventory.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
(out / "tracked-paths.txt").write_text("\n".join(tracked), encoding="utf-8")
(out / "all-directories.txt").write_text("\n".join(sorted(all_dirs)), encoding="utf-8")
top = [(k, v) for k, v in groups.items() if len(Path(k).parts) == 1]
codex = [(k, v) for k, v in groups.items() if len(Path(k).parts) == 2 and k.startswith(".codex")]
print(json.dumps({
    "free_bytes": baseline["disk"]["free"], "top": sorted(top, key=lambda x:x[1]["bytes"], reverse=True)[:12],
    "codex_top": sorted(codex, key=lambda x:x[1]["bytes"], reverse=True)[:35],
    "reparse_count": len(reparse), "errors": len(errors), "report": str(out / "inventory.json")
}, indent=2))
