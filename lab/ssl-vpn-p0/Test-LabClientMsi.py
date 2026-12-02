"""Generate and inspect the SSL-P0-only WiX/MSI contract; never install."""
import ctypes
from ctypes import wintypes
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

HOST = "KVP-P0-CLIENT"
CONDITION = f'Installed OR ComputerName = "{HOST}"'
NEEDLE = '<Property Id="CandidateShippingState" Value="NO_GO" />'
MARKER = '<Property Id="KERMARIA_LAB_ONLY" Value="1" />'
MESSAGE = "Installation reservee au client de qualification SSL."


def transform(source: str) -> str:
    if source.count(NEEDLE) != 1 or "KERMARIA_LAB_ONLY" in source or HOST in source:
        raise ValueError("Unrecognized or already modified WiX source")
    launch = f'<Launch Condition="Installed OR ComputerName = &quot;{HOST}&quot;" Message="{MESSAGE}" />'
    return source.replace(NEEDLE, NEEDLE + MARKER + launch)


def validate_tables(values: dict[str, str], conditions: list[str], version: str) -> None:
    if (values.get("KERMARIA_LAB_ONLY") != "1" or values.get("CandidateShippingState") != "NO_GO"
            or values.get("ProductVersion") != version or conditions.count(CONDITION) != 1
            or any("computername" in condition.casefold() and condition != CONDITION for condition in conditions)):
        raise ValueError("LAB MSI property, host launch condition or version mismatch")


def validate_generated_wxs(text: str) -> None:
    root = ET.fromstring(text)
    nodes = list(root.iter())
    markers = [node for node in nodes if node.tag.rsplit("}", 1)[-1] == "Property"
               and node.get("Id") == "KERMARIA_LAB_ONLY" and node.get("Value") == "1"]
    launches = [node for node in nodes if node.tag.rsplit("}", 1)[-1] == "Launch"
                and node.get("Condition") == CONDITION]
    conflicting = [node for node in nodes if node.tag.rsplit("}", 1)[-1] == "Launch"
                   and "computername" in (node.get("Condition") or "").casefold() and node.get("Condition") != CONDITION]
    if len(markers) != 1 or len(launches) != 1 or conflicting:
        raise ValueError("LAB WiX marker or host launch condition missing")


def fixture_allows(condition: str, machine: str, installed: bool) -> bool:
    # This is deliberately a small fixture for the one permitted expression,
    # not an implementation of the MSI condition language.
    if condition != CONDITION:
        raise ValueError("Unexpected condition")
    return installed or machine == HOST


def self_test() -> None:
    values = {"KERMARIA_LAB_ONLY": "1", "CandidateShippingState": "NO_GO", "ProductVersion": "1.0.17"}
    generated = transform('<Wix><Package>' + NEEDLE + '</Package></Wix>')
    if generated.count(MARKER) != 1 or generated.count(f'Installed OR ComputerName = &quot;{HOST}&quot;') != 1:
        raise AssertionError("Generated LAB condition absent")
    validate_generated_wxs(generated)
    for source in ("", NEEDLE + NEEDLE, NEEDLE + MARKER, NEEDLE + CONDITION):
        try:
            transform(source)
        except ValueError:
            continue
        raise AssertionError("Unexpected or already LAB-marked WiX accepted")
    validate_tables(values, [CONDITION], "1.0.17")
    if (not fixture_allows(CONDITION, HOST, False) or fixture_allows(CONDITION, "OTHER-CLIENT", False)
            or not fixture_allows(CONDITION, HOST, True) or not fixture_allows(CONDITION, "OTHER-CLIENT", True)):
        raise AssertionError("Fixture host decision failed")
    for conditions in ([], [CONDITION, CONDITION], [CONDITION + " OR 1"], [CONDITION, f'ComputerName = "{HOST}"']):
        try:
            validate_tables(values, conditions, "1.0.17")
        except ValueError:
            continue
        raise AssertionError("Missing, duplicate or weakened launch condition accepted")
    print("PASS generated WiX condition and permitted/refused hostname fixtures (not MSI runtime)")


def inspect_msi(path: str, version: str) -> None:
    if Path(path).name != f"Kermaria-VPN-Client-{version}-win-x64-LAB_ONLY.msi":
        raise ValueError("Unexpected LAB MSI name")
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

    def check(code: int) -> None:
        if code:
            raise RuntimeError(f"Windows Installer error {code}")

    db = wintypes.UINT()
    check(msi.MsiOpenDatabaseW(path, None, ctypes.byref(db)))
    def rows(query: str, count: int) -> list[list[str]]:
        view = wintypes.UINT()
        check(msi.MsiDatabaseOpenViewW(db, query, ctypes.byref(view)))
        try:
            check(msi.MsiViewExecute(view, 0))
            result = []
            while True:
                record = wintypes.UINT()
                code = msi.MsiViewFetch(view, ctypes.byref(record))
                if code == 259:
                    return result
                check(code)
                try:
                    fields = []
                    for index in range(1, count + 1):
                        size = wintypes.DWORD(8192)
                        text = ctypes.create_unicode_buffer(size.value)
                        check(msi.MsiRecordGetStringW(record, index, text, ctypes.byref(size)))
                        fields.append(text.value)
                    result.append(fields)
                finally:
                    msi.MsiCloseHandle(record)
        finally:
            msi.MsiCloseHandle(view)
    try:
        property_rows = rows("SELECT `Property`,`Value` FROM `Property`", 2)
        values = dict(property_rows)
        if len(values) != len(property_rows):
            raise ValueError("Duplicate MSI property")
        conditions = [row[0] for row in rows("SELECT `Condition` FROM `LaunchCondition`", 1)]
        validate_tables(values, conditions, version)
    finally:
        msi.MsiCloseHandle(db)
    print("PASS SSL LAB MSI marker, P0 launch condition, version and NO_GO")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 4 and sys.argv[1] == "--write-wxs":
        text = Path(sys.argv[2]).read_text(encoding="utf-8-sig")
        with Path(sys.argv[3]).open("x", encoding="utf-8", newline="") as output:
            output.write(transform(text))
    elif len(sys.argv) == 3 and sys.argv[1] == "--check-wxs":
        validate_generated_wxs(Path(sys.argv[2]).read_text(encoding="utf-8-sig"))
        print("PASS SSL LAB WiX marker and host launch condition")
    elif len(sys.argv) == 3:
        inspect_msi(sys.argv[1], sys.argv[2])
    else:
        raise SystemExit("Expected --self-test, --write-wxs SOURCE OUTPUT, --check-wxs WXS or MSI VERSION")
