"""Static and harvested-payload checks; no installer or signing is executed."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

MSI = Path(__file__).resolve().parents[1]
NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
ADMIN_ID = "F5981e89dc55d5b4296ae5fc55a77f984"


class AdminPackagingTests(unittest.TestCase):
    def test_management_starts_at_install_and_with_windows(self):
        package = ET.parse(MSI / "Package.wxs")
        management = package.find(".//w:ServiceInstall[@Id='ServerManagement']", NS)
        self.assertEqual(management.get("Start"), "auto")
        self.assertEqual(management.get("Account"), "LocalSystem")
        control = package.find(".//w:ServiceControl[@Id='ServerManagementControl']", NS)
        self.assertEqual(control.get("Start"), "install")
        self.assertEqual(control.get("Wait"), "yes")
        self.assertIsNone(package.find(".//w:ServiceInstall[@Name='KermariaVpnServerEngine']", NS))

    def test_harvest_and_shortcut_target_single_file(self):
        root = Path(tempfile.mkdtemp(prefix="kvp-admin-packaging-"))
        admin = root / "admin"
        admin.mkdir()
        exe = admin / "Kermaria.Server.Admin.exe"
        exe.write_bytes(b"fixture")
        harvested = root / "Payload.wxs"
        try:
            subprocess.run([sys.executable, "-B", str(MSI / "payload.py"), str(root), str(harvested)], check=True)
            payload = ET.parse(harvested)
            package = ET.parse(MSI / "Package.wxs")
            files = [f for tree in (payload, package) for f in tree.findall(".//w:File", NS)
                     if (f.get("Source") or "").replace("\\", "/").endswith("admin/Kermaria.Server.Admin.exe")]
            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].get("Id"), ADMIN_ID)
            shortcut = package.find(".//w:Shortcut[@Id='ServerAdminStartMenu']", NS)
            self.assertEqual(shortcut.get("Target"), f"[#{ADMIN_ID}]")
            component = package.find(".//w:Component[@Id='ServerAdminShortcut']", NS)
            self.assertEqual(component.get("Directory"), "ProgramMenuFolder")
            self.assertEqual(component.find("w:RegistryValue", NS).get("KeyPath"), "yes")
            self.assertIsNotNone(package.find(".//w:ComponentRef[@Id='ServerAdminShortcut']", NS))
        finally:
            harvested.unlink(missing_ok=True)
            exe.unlink(missing_ok=True)
            admin.rmdir()
            root.rmdir()

    def test_publish_sign_and_manifest_order(self):
        script = (MSI / "Build-Msi.ps1").read_text(encoding="utf-8")
        self.assertIn("@('server/production-edition/Admin/Admin.csproj','admin')", script)
        self.assertIn("StartsWith('admin/',[StringComparison]::OrdinalIgnoreCase)", script)
        self.assertIn("Test-Path -LiteralPath $adminExe -PathType Leaf", script)
        self.assertIn("(Join-Path $payload 'admin'),(Join-Path $payload 'host')", script)
        self.assertLess(script.index("-ArtifactPath @($owned.FullName + $resign)"), script.index("$files=@(Get-ChildItem $payload -Recurse -File"))
        self.assertLess(script.index("$files=@(Get-ChildItem $payload -Recurse -File"), script.index("$cms.ComputeSignature($signer)"))

    def test_msi_package_binding_does_not_check_admission_material(self):
        control_api = MSI.parents[1] / "control-api" / "Kermaria.ControlApi"
        source = (control_api / "EnginePackageRefresh.cs").read_text(encoding="utf-8")
        offline, refresh, activation = source.split("    private static async Task<", 2)
        self.assertIn("var package = VerifyPayload();", offline)
        self.assertIn("using var journalLease = installerManaged ? null :", refresh)
        self.assertEqual(refresh.count("await ValidatePackageActivation("), 1)
        self.assertNotIn("await CheckTransitionCandidate(", refresh)
        self.assertNotIn("await VerifyRefreshJournal(", refresh)
        self.assertIn("await CheckTransitionCandidate(", activation)
        self.assertIn("return await VerifyRefreshJournal(", activation)
        self.assertIn("replayJournalsMustNotBeRestored = true", refresh)


if __name__ == "__main__":
    unittest.main()
