#!/usr/bin/env python3
"""Prepare an isolated LAB_ONLY userspace without installing host services."""
import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess


def refresh_libraries(destination):
    env = dict(os.environ, LD_LIBRARY_PATH=str(destination / "usr/lib/ipsec") + ":" + str(destination / "usr/lib/x86_64-linux-gnu"))
    pending = [p for p in destination.rglob("*") if p.is_file() and not p.is_symlink()]
    missing = set()
    for path in pending:
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        result = subprocess.run(["/usr/bin/ldd", str(path)], text=True, capture_output=True, env=env)
        for line in result.stdout.splitlines():
            if "not found" in line:
                missing.add(line.strip().split()[0])
            for name in re.findall(r"(?:=>\s+)?(/[\w/+.:-]+)", line):
                source = Path(name)
                if not source.is_file() or source.is_relative_to(destination):
                    continue
                target = destination / name.lstrip("/")
                if not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source.resolve(), target)
    return missing


def prepare(packages: Path, destination: Path):
    if destination.exists():
        raise RuntimeError("Use a new LAB_ONLY root directory")
    destination.mkdir(parents=True, mode=0o700)
    for package in sorted(packages.glob("*.deb")):
        subprocess.run(["/usr/bin/dpkg-deb", "--extract", str(package), str(destination)], check=True)
    tools = ["/usr/sbin/ip", "/usr/bin/ping", "/usr/bin/openssl", "/usr/bin/bash", "/usr/bin/dash"]
    for tool in tools:
        target = destination / tool.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(tool).resolve(), target)
    (destination / "bin").symlink_to("usr/bin")
    (destination / "sbin").symlink_to("usr/sbin")
    (destination / "lib").symlink_to("usr/lib")
    (destination / "usr/bin/sh").symlink_to("dash")
    missing = refresh_libraries(destination)
    for directory in ["run", "tmp", "var/log", "var/run", "dev", "proc", "etc/ppp", "etc/swanctl/private", "etc/swanctl/x509", "etc/swanctl/x509ca"]:
        (destination / directory).mkdir(parents=True, exist_ok=True)
    for name, major, minor in [("null", 1, 3), ("random", 1, 8), ("urandom", 1, 9), ("ppp", 108, 0)]:
        os.mknod(destination / "dev" / name, stat.S_IFCHR | 0o600, os.makedev(major, minor))
    # No connection to host syslog, resolver, services, identity or configuration.
    (destination / "etc/strongswan.conf").write_text("charon {\n load_modular = yes\n plugins { include strongswan.d/charon/*.conf }\n filelog { /var/log/charon.log { default = 1\n flush_line = yes } }\n}\ninclude strongswan.d/*.conf\n")
    (destination / "etc/ppp/options").write_text("")
    print("LAB_ONLY root prepared; optional missing libraries:", ",".join(sorted(missing)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("packages", type=Path)
    parser.add_argument("destination", type=Path)
    arguments = parser.parse_args()
    prepare(arguments.packages.resolve(), arguments.destination.resolve())
