import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from OpenVpnMsiContract import assert_client_variant

BASE = Path(__file__).parent


class OpenVpnClientVariantTests(unittest.TestCase):
    def test_variant_and_standard_are_distinct(self):
        candidate = {'ProductName': 'Kermaria VPN Client OpenVPN LAB ONLY', 'KERMARIA_LAB_OPENVPN_CANDIDATE': '1'}
        standard = {'ProductName': 'Kermaria VPN'}
        worker = ['kvp-openvpn-client-worker.exe']
        assert_client_variant(candidate, worker, True)
        assert_client_variant(standard, [], False)
        for properties, files, candidate_flag in [(candidate, worker, False), (standard, [], True),
                                                  (candidate, [], True), (candidate, worker * 2, True),
                                                  (standard, worker, False),
                                                  ({**candidate, 'KERMARIA_LAB_OPENVPN_CANDIDATE': '0'}, worker, True)]:
            with self.subTest(properties=properties, files=files, candidate=candidate_flag):
                with self.assertRaises(AssertionError):
                    assert_client_variant(properties, files, candidate_flag)

    def test_commercial_identity_and_conditional_marker_in_authoring(self):
        text = (BASE / 'Package.wxs').read_text(encoding='utf-8')
        root = ET.fromstring(text)
        ns = {'w': 'http://wixtoolset.org/schemas/v4/wxs'}
        package = root.find('w:Package', ns)
        self.assertEqual(package.get('UpgradeCode'), 'D708401E-830A-47A6-B8F0-C0B74B3935B4')
        self.assertIn('<?ifdef OpenVpnCommunityCandidate ?>', text)
        self.assertEqual(package.find("w:Property[@Id='KERMARIA_LAB_OPENVPN_CANDIDATE']", ns).get('Value'), '1')
        self.assertEqual({e.get('Name') for e in root.findall('.//w:ServiceInstall', ns)},
                         {'KermariaVpnClientService','KermariaVpnClientPolicy','KermariaVpnClientTrayManager',
                          'KermariaVpnClientTunnel','KermariaVpnClientUpdater'})
        self.assertEqual(root.find(".//w:Directory[@Id='PRODUCTFOLDER']", ns).get('Name'), 'Kermaria VPN')
        self.assertEqual(root.find(".//w:Directory[@Id='INSTALLFOLDER']", ns).get('Name'), 'Client')


if __name__ == '__main__':
    unittest.main(verbosity=2)
