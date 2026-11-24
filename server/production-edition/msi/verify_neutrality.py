"""Reject known environment markers in a Windows MSI or its unpacked payload."""
import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--marker", action="append", required=True)
    args = parser.parse_args()
    markers = [marker.lower() for marker in args.marker if marker.strip()]
    if not markers:
        parser.error("at least one environment marker is required")
    encoded = tuple(
        marker.encode(encoding)
        for marker in markers
        for encoding in ("utf-8", "utf-16-le", "utf-16-be")
    )
    root = args.path.absolute()
    if root.is_symlink() or root.is_junction() or not root.exists():
        raise SystemExit("Missing or redirected audit input")
    paths = root.rglob("*") if root.is_dir() else [root]
    failures = 0
    for path in paths:
        if path.is_symlink() or path.is_junction():
            raise SystemExit("Redirected payload refused")
        if not path.is_file():
            continue
        relative = path.relative_to(root) if root.is_dir() else Path(path.name)
        data = path.read_bytes().lower()
        name = relative.as_posix().lower()
        if any(marker in name for marker in markers) or any(marker in data for marker in encoded):
            print(f"Environment marker in {relative.as_posix()}")
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
