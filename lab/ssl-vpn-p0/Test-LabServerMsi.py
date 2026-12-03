"""Generate and inspect the server-only SSL LAB MSI condition; never install."""
import ctypes
import contextlib
import io
from ctypes import wintypes
import importlib.util
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

_path = Path(__file__).with_name("Test-LabClientMsi.py")
_spec = importlib.util.spec_from_file_location("lab_client_contract", _path)
contract = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(contract)
contract.HOST = "KVP-P0-SERVER"
contract.CONDITION = f'ComputerName = "{contract.HOST}"'
contract.NEEDLE = '<Property Id="VpnAdmissionDefault" Value="DENY" />'
contract.MARKER = '<Property Id="KERMARIA_LAB_ONLY" Value="1" /><Property Id="CandidateShippingState" Value="NO_GO" />'
contract.MESSAGE = "Installation et maintenance reservees au serveur de qualification SSL."


def transform(source: str) -> str:
    if "CandidateShippingState" in source:
        raise ValueError("Official WiX already contains candidate state")
    return contract.transform(source)


def validate_wxs(source: str) -> None:
    contract.validate_generated_wxs(source)
    states = [node for node in ET.fromstring(source).iter() if node.tag.rsplit("}", 1)[-1] == "Property"
              and node.get("Id") == "CandidateShippingState"]
    if len(states) != 1 or states[0].get("Value") != "NO_GO":
        raise ValueError("SSL LAB server candidate state invalid")


def inspect_msi(path: str, version: str) -> None:
    if Path(path).name != f"Kermaria-VPN-Server-{version}-x64-LAB-SSL.msi":
        raise ValueError("Unexpected LAB server MSI name")
    msi = ctypes.WinDLL("msi", use_last_error=True)
    for name, types in {
        "MsiOpenDatabaseW": [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)],
        "MsiDatabaseOpenViewW": [wintypes.UINT, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)],
        "MsiViewExecute": [wintypes.UINT, wintypes.UINT],
        "MsiViewFetch": [wintypes.UINT, ctypes.POINTER(wintypes.UINT)],
        "MsiRecordGetStringW": [wintypes.UINT, wintypes.UINT, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)],
        "MsiCloseHandle": [wintypes.UINT],
    }.items():
        getattr(msi, name).argtypes = types
        getattr(msi, name).restype = wintypes.UINT
    def check(code):
        if code: raise RuntimeError(f"Windows Installer error {code}")
    db = wintypes.UINT(); check(msi.MsiOpenDatabaseW(path, None, ctypes.byref(db)))
    def rows(query, count):
        view = wintypes.UINT(); check(msi.MsiDatabaseOpenViewW(db, query, ctypes.byref(view)))
        try:
            check(msi.MsiViewExecute(view, 0)); result = []
            while True:
                record = wintypes.UINT(); code = msi.MsiViewFetch(view, ctypes.byref(record))
                if code == 259: return result
                check(code)
                try:
                    fields = []
                    for index in range(1, count + 1):
                        size = wintypes.DWORD(8192); text = ctypes.create_unicode_buffer(size.value)
                        check(msi.MsiRecordGetStringW(record, index, text, ctypes.byref(size)))
                        fields.append(text.value)
                    result.append(fields)
                finally: msi.MsiCloseHandle(record)
        finally: msi.MsiCloseHandle(view)
    try:
        pairs = rows("SELECT `Property`,`Value` FROM `Property`", 2)
        values = dict(pairs)
        if len(values) != len(pairs): raise ValueError("Duplicate MSI property")
        if values.get("ProductName") != "Kermaria VPN Server" or values.get("UpgradeCode", "").upper() != "{88A3FB49-BA45-49C7-BDC6-5C981CC22D6B}":
            raise ValueError("Server MSI product identity mismatch")
        contract.validate_tables(values, [x[0] for x in rows("SELECT `Condition` FROM `LaunchCondition`", 1)], version)
        contract.validate_launch_sequence(rows("SELECT `Condition`,`Sequence` FROM `InstallExecuteSequence` WHERE `Action` = 'LaunchConditions'", 2))
    finally: msi.MsiCloseHandle(db)
    print("PASS SSL LAB server MSI marker, host, execution sequence, version and NO_GO")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        contract.self_test()
        contract.validate_tables({"KERMARIA_LAB_ONLY":"1", "CandidateShippingState":"NO_GO", "ProductVersion":"1.0.55"}, [contract.CONDITION], "1.0.55")
        source = (Path(__file__).resolve().parents[2] / "server/production-edition/msi/Package.wxs").read_text(encoding="utf-8-sig")
        if "KERMARIA_LAB_ONLY" in source or contract.HOST in source:
            raise ValueError("Official WiX contains LAB settings")
        validate_wxs(transform(source))
        try: transform(source + '<Property Id="CandidateShippingState" Value="NO_GO" />')
        except ValueError: pass
        else: raise AssertionError("Existing candidate property accepted")
    elif len(sys.argv) == 3 and sys.argv[1] == "--test-msi-evaluation":
        with contextlib.redirect_stdout(io.StringIO()): contract.test_native_condition(sys.argv[2])
        print("PASS Windows Installer evaluates server-only condition for install and maintenance; no installation")
    elif len(sys.argv) == 4 and sys.argv[1] == "--write-wxs":
        text = Path(sys.argv[2]).read_text(encoding="utf-8-sig")
        generated = transform(text)
        with Path(sys.argv[3]).open("x", encoding="utf-8", newline="") as output: output.write(generated)
    elif len(sys.argv) == 3 and sys.argv[1] == "--check-wxs":
        validate_wxs(Path(sys.argv[2]).read_text(encoding="utf-8-sig"))
        print("PASS SSL LAB server WiX marker and host condition")
    elif len(sys.argv) == 3:
        inspect_msi(sys.argv[1], sys.argv[2])
    else:
        raise SystemExit("Expected --self-test, --test-msi-evaluation MSI, --write-wxs SOURCE OUTPUT, --check-wxs WXS or MSI VERSION")
