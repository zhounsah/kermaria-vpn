"""Generate and inspect the SSL-P0-only WiX/MSI contract; never install."""
import ctypes
from ctypes import wintypes
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

HOST = "KVP-P0-CLONE1"
CONDITION = f'ComputerName = "{HOST}"'
NEEDLE = '<Property Id="CandidateShippingState" Value="NO_GO" />'
MARKER = '<Property Id="KERMARIA_LAB_ONLY" Value="1" />'
MESSAGE = "Installation et maintenance reservees au client de qualification SSL."


def transform(source: str) -> str:
    if source.count(NEEDLE) != 1 or "KERMARIA_LAB_ONLY" in source or HOST in source:
        raise ValueError("Unrecognized or already modified WiX source")
    launch = f'<Launch Condition="ComputerName = &quot;{HOST}&quot;" Message="{MESSAGE}" />'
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


def validate_launch_sequence(rows: list[list[str]]) -> None:
    # LaunchConditions must run unconditionally in the execution sequence,
    # including silent installs and maintenance/uninstall.
    if len(rows) != 1 or rows[0][0] != "" or not rows[0][1].isdigit() or int(rows[0][1]) <= 0:
        raise ValueError("LAB MSI LaunchConditions execution sequence is conditional or missing")


def fixture_allows(condition: str, machine: str, installed: bool) -> bool:
    # This is deliberately a small fixture for the one permitted expression,
    # not an implementation of the MSI condition language.
    if condition != CONDITION:
        raise ValueError("Unexpected condition")
    return machine == HOST


def self_test() -> None:
    values = {"KERMARIA_LAB_ONLY": "1", "CandidateShippingState": "NO_GO", "ProductVersion": "1.0.17"}
    generated = transform('<Wix><Package>' + NEEDLE + '</Package></Wix>')
    if generated.count(MARKER) != 1 or generated.count(f'ComputerName = &quot;{HOST}&quot;') != 1:
        raise AssertionError("Generated LAB condition absent")
    validate_generated_wxs(generated)
    for source in ("", NEEDLE + NEEDLE, NEEDLE + MARKER, NEEDLE + CONDITION):
        try:
            transform(source)
        except ValueError:
            continue
        raise AssertionError("Unexpected or already LAB-marked WiX accepted")
    validate_tables(values, [CONDITION], "1.0.17")
    validate_launch_sequence([["", "100"]])
    for sequence in ([], [["NOT Installed", "100"]], [["", "0"]], [["", "100"], ["", "200"]]):
        try:
            validate_launch_sequence(sequence)
        except ValueError:
            continue
        raise AssertionError("Missing or conditional execution sequence accepted")
    if (not fixture_allows(CONDITION, HOST, False) or fixture_allows(CONDITION, "OTHER-CLIENT", False)
            or not fixture_allows(CONDITION, HOST, True) or fixture_allows(CONDITION, "OTHER-CLIENT", True)):
        raise AssertionError("Fixture host decision failed")
    for conditions in ([], [CONDITION, CONDITION], [CONDITION + " OR 1"],
                       [f'Installed OR {CONDITION}'], [CONDITION, f'Installed OR {CONDITION}']):
        try:
            validate_tables(values, conditions, "1.0.17")
        except ValueError:
            continue
        raise AssertionError("Missing, duplicate or weakened launch condition accepted")
    print("PASS generated WiX condition and permitted/refused hostname fixtures (not MSI runtime)")


def test_native_condition(path: str) -> None:
    # Open an existing local MSI for condition evaluation only; never install it.
    msi = ctypes.WinDLL("msi", use_last_error=True)
    msi.MsiOpenPackageExW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.UINT)]
    msi.MsiOpenPackageExW.restype = wintypes.UINT
    msi.MsiSetPropertyW.argtypes = [wintypes.UINT, wintypes.LPCWSTR, wintypes.LPCWSTR]
    msi.MsiSetPropertyW.restype = wintypes.UINT
    msi.MsiEvaluateConditionW.argtypes = [wintypes.UINT, wintypes.LPCWSTR]
    msi.MsiEvaluateConditionW.restype = ctypes.c_int
    msi.MsiCloseHandle.argtypes = [wintypes.UINT]
    msi.MsiCloseHandle.restype = wintypes.UINT
    package = wintypes.UINT()
    code = msi.MsiOpenPackageExW(str(Path(path).resolve(strict=True)), 1, ctypes.byref(package))
    if code:
        raise RuntimeError(f"Windows Installer package open error {code}")
    try:
        for machine, installed, expected in ((HOST, False, 1), (HOST, True, 1),
                                             ("OTHER-CLIENT", False, 0), ("OTHER-CLIENT", True, 0)):
            for name, value in (("ComputerName", machine), ("Installed", "1" if installed else None)):
                code = msi.MsiSetPropertyW(package, name, value)
                if code:
                    raise RuntimeError(f"Windows Installer property error {code}")
            result = msi.MsiEvaluateConditionW(package, CONDITION)
            if result != expected:
                raise AssertionError(f"Windows Installer condition mismatch: {machine}, installed={installed}, result={result}")
    finally:
        msi.MsiCloseHandle(package)
    print("PASS Windows Installer evaluates clone-only condition for install and maintenance; no installation")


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
        validate_launch_sequence(rows("SELECT `Condition`,`Sequence` FROM `InstallExecuteSequence` WHERE `Action` = 'LaunchConditions'", 2))
    finally:
        msi.MsiCloseHandle(db)
    print("PASS SSL LAB MSI marker, P0 launch condition, version and NO_GO")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 3 and sys.argv[1] == "--test-msi-evaluation":
        test_native_condition(sys.argv[2])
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
        raise SystemExit("Expected --self-test, --test-msi-evaluation MSI, --write-wxs SOURCE OUTPUT, --check-wxs WXS or MSI VERSION")
