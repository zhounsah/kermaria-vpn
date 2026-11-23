import importlib.machinery
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "verify-ipsec-owner"
loader = importlib.machinery.SourceFileLoader("guard", str(path))
spec = importlib.util.spec_from_loader(loader.name, loader)
guard = importlib.util.module_from_spec(spec)
loader.exec_module(guard)
loader = importlib.machinery.SourceFileLoader("site_safety", str(path.with_name("verify-ipsec-ha-safety")))
spec = importlib.util.spec_from_loader(loader.name, loader)
safety = importlib.util.module_from_spec(spec)
loader.exec_module(safety)

CIB = '''<cib have-quorum="1"><configuration><crm_config><cluster_property_set id="p">
<nvpair name="stonith-enabled" value="true"/><nvpair name="startup-fencing" value="true"/>
<nvpair name="no-quorum-policy" value="stop"/><nvpair name="maintenance-mode" value="false"/>
</cluster_property_set></crm_config><resources>
<group id="ownership"><primitive id="disk"/><primitive id="service-ip"/><primitive id="management-ip"/></group>
<primitive id="vpn"><meta_attributes><nvpair name="resource-stickiness" value="INFINITY"/></meta_attributes></primitive>
<primitive id="fence" class="stonith"/></resources><constraints>
<rsc_order first="ownership" then="vpn" kind="Mandatory"/>
<rsc_colocation rsc="vpn" with-rsc="ownership" score="INFINITY"/>
</constraints></configuration></cib>'''
STATUS = '''<crm_mon><resources><group id="ownership">
<resource id="disk" active="true" role="Started"><node name="local"/></resource>
<resource id="service-ip" active="true" role="Started"><node name="local"/></resource>
<resource id="management-ip" active="true" role="Started"><node name="local"/></resource>
</group></resources></crm_mon>'''


class GuardTests(unittest.TestCase):
    def test_start_before_vpn_is_active(self):
        members = guard.check_cib(CIB, "vpn", ["ownership"])
        guard.check_status(STATUS, members, "local")

    def test_reject_unsafe_cib(self):
        for broken in (CIB.replace('have-quorum="1"', 'have-quorum="0"'),
                       CIB.replace('name="stonith-enabled" value="true"', 'name="stonith-enabled" value="false"'),
                       CIB.replace('name="no-quorum-policy" value="stop"', 'name="no-quorum-policy" value="ignore"'),
                       CIB.replace('score="INFINITY"', 'score="100"'),
                       CIB.replace('kind="Mandatory"', 'kind="Optional"'),
                       CIB.replace('name="resource-stickiness" value="INFINITY"', 'name="resource-stickiness" value="0"')):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                guard.check_cib(broken, "vpn", ["ownership"])

    def test_reject_missing_or_remote_owner(self):
        members = guard.check_cib(CIB, "vpn", ["ownership"])
        for status in (STATUS.replace('name="local"', 'name="remote"', 1),
                       STATUS.replace('active="true"', 'active="false"', 1),
                       STATUS.replace('id="disk"', 'id="other"')):
            with self.subTest(status=status), self.assertRaises(ValueError):
                guard.check_status(status, members, "local")

    def test_reject_clone(self):
        broken = CIB.replace('<primitive id="vpn">', '<clone id="cl"><primitive id="vpn">').replace('</meta_attributes></primitive>', '</meta_attributes></primitive></clone>')
        with self.assertRaises(ValueError):
            guard.check_cib(broken, "vpn", ["ownership"])

    def test_ssh_control_requires_the_started_owner(self):
        members = guard.check_cib(CIB, "vpn", ["ownership"])
        with self.assertRaises(ValueError):
            guard.check_status(STATUS, [*members, "vpn"], "local")
        running = STATUS.replace("</resources>", '<resource id="vpn" active="true" role="Started"><node name="local"/></resource></resources>')
        guard.check_status(running, [*members, "vpn"], "local")

    def test_reject_automatic_failback_preference(self):
        broken = CIB.replace("</constraints>", '<rsc_location rsc="ownership" node="local" score="INFINITY"/></constraints>')
        with self.assertRaises(ValueError):
            guard.check_cib(broken, "vpn", ["ownership"])

    def test_witness_requires_authenticated_three_vote_observation(self):
        text = "Model: Net\nQNetd host: witness.example:5403\nQuorate: Yes\nExpected votes: 3\nState: Connected\nTLS active: Yes (client certificate sent)"
        self.assertTrue(safety.witness_status(text, "witness.example:5403"))
        self.assertFalse(safety.witness_status(text.replace("Connected", "Disconnected"), "witness.example:5403"))
        self.assertFalse(safety.witness_status(text.replace("votes: 3", "votes: 2"), "witness.example:5403"))

    def test_fence_map_keeps_only_registered_appliances(self):
        cib = CIB.replace("</cluster_property_set>", '<nvpair name="stonith-action" value="off"/></cluster_property_set>')
        cib = cib.replace('<primitive id="fence" class="stonith"/>', '<primitive id="fence" class="stonith" type="fence_kermaria_hyperv"><instance_attributes><nvpair name="pcmk_host_check" value="static-list"/><nvpair name="pcmk_host_list" value="left right"/></instance_attributes></primitive>')
        self.assertTrue(safety.active_fence(cib, "fence", ["left", "right"]))
        self.assertFalse(safety.active_fence(cib, "fence", ["left", "unrelated"]))


if __name__ == "__main__":
    unittest.main()
