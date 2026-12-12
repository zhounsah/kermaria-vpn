"""Static boundary checks only: no MSI, SCM, service, or network access."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

MSI = Path(__file__).resolve().parents[1]
SERVER = MSI.parents[1]
NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}


def upgrade_service_names(source):
    """Resolve the deliberately explicit allowlist; fail if its form changes."""
    names = re.search(r'private static readonly string\[\] Names = \[(.*?)\];', source, re.S)
    expression = re.search(r'ForUpgrade\(string root\)\s*=>\s*ReadOwned\(root, Names\.Concat\(\[(.*?)\]\)\);', source, re.S)
    if not names or not expression:
        raise ValueError("Review the changed upgrade service ownership contract")
    tokens = re.findall(r'"([^"]+)"', names.group(1))
    constants = dict(re.findall(r'(?:internal|private) const string (\w+) = "([^"]+)";', source))
    for symbol in (part.strip() for part in expression.group(1).split(',')):
        if symbol not in constants:
            raise ValueError("Review an unknown upgrade service")
        tokens.append(constants[symbol])
    return tokens


class CrlOwnershipContractTests(unittest.TestCase):
    def test_msi_owns_management_but_does_not_register_crl(self):
        package = ET.parse(MSI / "Package.wxs")
        services = package.findall(".//w:ServiceInstall", NS)
        self.assertEqual([(s.get("Name"), s.get("Start")) for s in services],
                         [("KermariaVpnServerManagement", "auto")])
        control = package.find(".//w:ServiceControl[@Id='ServerManagementControl']", NS)
        self.assertEqual(control.get("Start"), "install")

    def test_upgrade_scope_is_explicit_and_needs_review_if_crl_added(self):
        source = (MSI / "Maintenance" / "ExplicitServiceGuard.cs").read_text(encoding="utf-8")
        expected = ["KermariaVpnTcpIngress", "KermariaVpnIngressObservation",
                    "KermariaVpnServerEngine", "KermariaVpnServerManagement"]
        self.assertEqual(upgrade_service_names(source), expected)
        changed = source.replace('"KermariaVpnTcpIngress",',
                                 '"KermariaVpnServerCrl", "KermariaVpnTcpIngress",', 1)
        self.assertNotEqual(upgrade_service_names(changed), expected)

    def test_product_publisher_has_separate_explicit_install_path(self):
        install = (SERVER / "production-edition" / "install" / "ServerInstallation.ps1").read_text(encoding="utf-8")
        self.assertIn("name='KermariaVpnServerCrl';exe='crl/CrlService.exe'", install)
        self.assertIn("'--Crl:RenewEnabled','false','--Urls',('http://127.0.0.1:'+$Spec.crl.port)", install)
        self.assertIn("if($StartServices){", install)


if __name__ == "__main__":
    unittest.main()
