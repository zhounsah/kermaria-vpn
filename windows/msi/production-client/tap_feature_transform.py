"""Restrict the pinned OpenVPN MSI to TAP without changing the vendor package."""
import ctypes
from ctypes import wintypes as win
from pathlib import Path
import shutil
import subprocess
import sys


MSI = ctypes.WinDLL("msi")
for name, arguments in {
    "MsiOpenDatabaseW": [win.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(win.UINT)],
    "MsiDatabaseOpenViewW": [win.UINT, win.LPCWSTR, ctypes.POINTER(win.UINT)],
    "MsiViewExecute": [win.UINT, win.UINT],
    "MsiViewFetch": [win.UINT, ctypes.POINTER(win.UINT)],
    "MsiRecordGetStringW": [win.UINT, win.UINT, win.LPWSTR, ctypes.POINTER(win.DWORD)],
    "MsiDatabaseCommit": [win.UINT],
    "MsiDatabaseApplyTransformW": [win.UINT, win.LPCWSTR, win.INT],
    "MsiCloseHandle": [win.UINT],
}.items():
    function = getattr(MSI, name)
    function.argtypes = arguments
    function.restype = win.UINT


def check(code):
    if code:
        raise RuntimeError(f"Windows Installer error {code}")


def sql(db, query, columns=0):
    view, record = win.UINT(), win.UINT()
    check(MSI.MsiDatabaseOpenViewW(db, query, ctypes.byref(view)))
    try:
        check(MSI.MsiViewExecute(view, 0))
        while columns:
            code = MSI.MsiViewFetch(view, ctypes.byref(record))
            if code == 259:
                return
            check(code)
            try:
                row = []
                for index in range(1, columns + 1):
                    size = win.DWORD(256)
                    value = ctypes.create_unicode_buffer(size.value)
                    check(MSI.MsiRecordGetStringW(record, index, value, ctypes.byref(size)))
                    row.append(value.value)
                yield row
            finally:
                MSI.MsiCloseHandle(record)
    finally:
        MSI.MsiCloseHandle(view)


def open_copy(path):
    db = win.UINT()
    check(MSI.MsiOpenDatabaseW(str(path), 1, ctypes.byref(db)))
    return db


def verify_levels(db):
    features = list(sql(db, "SELECT `Feature`, `Level` FROM `Feature`", 2))
    enabled = {name: level for name, level in features if level != "0"}
    if enabled != {"Drivers": "1", "Drivers.TAPWindows6": "1"}:
        raise ValueError(f"Unexpected enabled features: {enabled}")
    active_conditions = list(sql(db, "SELECT `Feature_` FROM `Condition` WHERE `Level` <> 0", 1))
    if active_conditions:
        raise ValueError("A Windows Installer condition can turn another feature on")
    level = list(sql(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'INSTALLLEVEL'", 1))
    if level != [["1"]]:
        raise ValueError("Unexpected install level")


def main(source, out, wix):
    modified = out / "tap-transform-base.msi"
    shutil.copyfile(source, modified)
    db = open_copy(modified)
    try:
        list(sql(db, "UPDATE `Feature` SET `Level` = 0 WHERE `Feature` <> 'Drivers' AND `Feature` <> 'Drivers.TAPWindows6'"))
        list(sql(db, "DELETE FROM `Condition` WHERE `Feature_` = 'Drivers.OvpnDco'"))
        list(sql(db, "UPDATE `Property` SET `Value` = '1' WHERE `Property` = 'INSTALLLEVEL'"))
        verify_levels(db)
        check(MSI.MsiDatabaseCommit(db))
    finally:
        MSI.MsiCloseHandle(db)

    transform = out / "tap-only.mst"
    subprocess.run([wix, "msi", "transform", str(source), str(modified),
                    "-val", "r", "-val", "g", "-val", "l", "-val", "u", "-val", "x",
                    "-o", str(transform)], check=True)
    verification = out / "tap-transform-verification.msi"
    shutil.copyfile(source, verification)
    db = open_copy(verification)
    try:
        check(MSI.MsiDatabaseApplyTransformW(db, str(transform), 0))
        verify_levels(db)
    finally:
        MSI.MsiCloseHandle(db)
    print("PASS: applied MSI transform selects only the official TAP feature and its parent.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
