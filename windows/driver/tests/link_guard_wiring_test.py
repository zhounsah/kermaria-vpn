from pathlib import Path
root=Path(__file__).resolve().parent.parent
driver=(root / "ndis_skeleton.c").read_text(encoding="utf-8")
project=(root / "KermariaVpnLab.vcxproj").read_text(encoding="utf-8")
assert project.count("KVP_LAB_LINK_MODEL_WIRED=1") == 3
assert "<ClCompile Include=\"kvp_link_admission_lab.c\" />" in project
assert "<ClInclude Include=\"kvp_link_admission_lab.h\" />" in project
expected={
    "KvpLinkAdmissionInitialize(&adapter->link_admission)": 1,
    "KvpLinkAdmissionDestroy(&adapter->link_admission)": 2,
    "KvpLinkAdmissionResume(&adapter->link_admission)": 1,
    "KvpLinkAdmissionInvalidate(&adapter->link_admission)": 4,
    "KvpLinkAdmissionRemove(&adapter->link_admission)": 3,
}
for invocation, count in expected.items():
    assert driver.count(invocation) == count, (invocation,driver.count(invocation))
assert "KvpNdisIndicateLinkStateLab(" not in driver
print("LAB_ONLY: linkage Init/Pause/Restart/Halt/Shutdown/Surprise present; aucune indication Connected")
