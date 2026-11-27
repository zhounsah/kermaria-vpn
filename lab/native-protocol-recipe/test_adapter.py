import importlib.machinery
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

# fcntl is only needed by the Linux entry point, not by these pure tests.
if sys.platform == 'win32':
    sys.modules['fcntl'] = types.SimpleNamespace()
loader = importlib.machinery.SourceFileLoader('adapter', str(Path(__file__).with_name('kermaria-native-protocols-v1')))
spec = importlib.util.spec_from_loader(loader.name, loader)
adapter = importlib.util.module_from_spec(spec)
loader.exec_module(adapter)

SCOPE = {'serverMachineId': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'organization': 'org', 'hub': 'hub'}
BASE = {'operation': 'set-protocols', 'requestId': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
        'leaseId': '00000000-0000-0000-0000-000000000000', 'expectedProtocolRevision': 1,
        'enabledProtocols': ['l2tp_ipsec', 'ikev2']}


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.original = {'revision': 1, 'enabled': [], 'pending': False, 'scope': SCOPE}
        (self.state / 'state.json').write_text(json.dumps(self.original))
        self.patches = [patch.object(adapter, 'STATE', self.state), patch.object(adapter, 'protected'),
                        patch.object(adapter, 'write_state', side_effect=self.save)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def save(self, state):
        (self.state / 'state.json').write_text(json.dumps(state))

    def test_activation_and_optimistic_revision(self):
        observed = []
        with patch.object(adapter, 'observe', side_effect=lambda: observed.copy()), patch.object(adapter, 'switch', side_effect=lambda target: observed.__setitem__(slice(None), target)):
            reply = adapter.handle(BASE, SCOPE)
            self.assertEqual(reply['protocolSelection']['enabled'], ['ikev2', 'l2tp_ipsec'])
            self.assertEqual(reply['protocolSelection']['revision'], 2)
            self.assertEqual(adapter.handle(BASE, SCOPE)['state'], 'native-protocols-changed')

    def test_drift_never_reports_ready(self):
        with patch.object(adapter, 'observe', return_value=['ikev2']):
            with self.assertRaisesRegex(adapter.Refusal, 'runtime-drift'):
                adapter.handle(BASE, SCOPE)

    def test_failure_rolls_back_and_pending_stays_if_rollback_fails(self):
        with patch.object(adapter, 'observe', return_value=[]), patch.object(adapter, 'switch', side_effect=[adapter.Refusal('bad'), adapter.Refusal('bad')]):
            with self.assertRaisesRegex(adapter.Refusal, 'transition-unconfirmed'):
                adapter.handle(BASE, SCOPE)
        self.assertTrue(json.loads((self.state / 'state.json').read_text())['pending'])
        with self.assertRaisesRegex(adapter.Refusal, 'state-recovery-required'):
            adapter.handle(BASE, SCOPE)

    def test_successful_rollback_preserves_revision(self):
        with patch.object(adapter, 'observe', return_value=[]), patch.object(adapter, 'switch', side_effect=[adapter.Refusal('bad'), None]):
            with self.assertRaises(adapter.Refusal):
                adapter.handle(BASE, SCOPE)
        self.assertEqual(json.loads((self.state / 'state.json').read_text()), self.original)

    def test_commit_write_failure_restores_old_ledger_and_runtime(self):
        observed = []
        def write(value):
            self.save(value)
            if value['revision'] == 2:
                raise OSError('fsync failed after replace')
        with patch.object(adapter, 'observe', side_effect=lambda: observed.copy()), \
             patch.object(adapter, 'switch', side_effect=lambda target: observed.__setitem__(slice(None), target)), \
             patch.object(adapter, 'write_state', side_effect=write):
            with self.assertRaisesRegex(adapter.Refusal, 'transition-unconfirmed'):
                adapter.handle(BASE, SCOPE)
        self.assertEqual(observed, [])
        self.assertEqual(json.loads((self.state / 'state.json').read_text()), self.original)

    def test_refusals(self):
        with self.assertRaises(adapter.Refusal):
            adapter.parse('{"operation":1,"operation":2}')
        with patch.object(adapter, 'observe', return_value=[]):
            for request in ({**BASE, 'enabledProtocols': ['wireguard']}, {**BASE, 'enabledProtocols': ['ikev2', 'ikev2']}, {**BASE, 'operation': 'open'}, {**BASE, 'context': {}}, {**BASE, 'unexpected': 1}):
                with self.subTest(request=request), self.assertRaises(adapter.Refusal):
                    adapter.handle(request, SCOPE)
            with self.assertRaisesRegex(adapter.Refusal, 'state-recovery-required'):
                adapter.handle(BASE, {**SCOPE, 'hub': 'other'})

    def test_missing_vici_connection_or_listener_fails_closed(self):
        info = {'ActiveState': 'active', 'SubState': 'running', 'MainPID': '99'}
        with patch.object(adapter, 'namespace', return_value=123), patch.object(adapter, 'unit_info', return_value=info), \
             patch.object(adapter.os, 'stat', return_value=types.SimpleNamespace(st_ino=123)), \
             patch.object(adapter.os, 'readlink', return_value='/usr/lib/ipsec/charon-systemd'):
            with patch.object(adapter, 'command', return_value=''):
                with self.assertRaisesRegex(adapter.Refusal, 'runtime-connections-unconfirmed'):
                    adapter.inspect('ikev2')
            with patch.object(adapter, 'command', side_effect=['recipe-ikev2: IKEv2\n', '']):
                with self.assertRaisesRegex(adapter.Refusal, 'runtime-listener-unconfirmed'):
                    adapter.inspect('ikev2')

    def test_unit_without_private_mounts_is_refused(self):
        output = ('LoadState=loaded\nFragmentPath=/etc/systemd/system/kermaria-recipe-ikev2.service\n'
                  'DropInPaths=\nNetworkNamespacePath=/run/netns/kermaria-recipe-ikev2\nPrivateMounts=no\n')
        with patch.object(adapter, 'command', return_value=output):
            with self.assertRaisesRegex(adapter.Refusal, 'unit-scope-unconfirmed'):
                adapter.unit_info('kermaria-recipe-ikev2.service', 'ikev2')


if __name__ == '__main__':
    unittest.main()
