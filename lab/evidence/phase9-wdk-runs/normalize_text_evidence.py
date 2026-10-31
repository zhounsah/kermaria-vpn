"""LAB_ONLY: remove trailing whitespace from copies of WDK text logs for Git.

Original logs and binary logs remain in the Windows build guest. This script
never reads or writes the .binlog files, source archives, or driver binaries.
"""

from pathlib import Path
import re
from zipfile import ZipFile

root = Path(__file__).parent
for path in root.rglob("*"):
    if not path.is_file() or path.name == "batch-console.log":
        continue
    if path.suffix.lower() not in {".log", ".exitcode", ".txt", ".json"}:
        continue
    original = path.read_bytes()
    normalized = re.sub(rb"[ \t]+(?=\r?\n|$)", b"", original)
    normalized = normalized.rstrip(b"\r\n") + b"\n"
    if normalized != original:
        path.write_bytes(normalized)

# Restore the exact INF copies: their SHA-256 must remain identical to the
# candidate INX used in each guest run, regardless of text-log normalization.
archives = {
    "p9-first-wdk-01": root.parent / "phase9-wdk-build" / "sources-driver-79cbd98b6920.zip",
    "p9-wdk-fix-02": root / "source-e0de82b" / "sources-driver-e0de82b.zip",
    "p9-wdk-fix-03": root / "source-75797cf" / "sources-driver-75797cf.zip",
    "p9-wdk-signoff-04": root / "source-3875a5c" / "sources-driver-3875a5c.zip",
}
for run, archive in archives.items():
    with ZipFile(archive) as package:
        inf_bytes = package.read("windows/driver/package/KermariaVpnLab.inx")
    (root / run / "KermariaVpnLab-candidate.inf").write_bytes(inf_bytes)
