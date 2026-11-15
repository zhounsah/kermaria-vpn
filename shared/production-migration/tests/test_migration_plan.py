import copy
import importlib.util
from pathlib import Path
import socket
import unittest

spec = importlib.util.spec_from_file_location('migration_plan', Path(__file__).resolve().parents[1] / 'migration_plan.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


def plan(edition='client'):
    old = 'KermariaVpnTunnel' if edition == 'client' else 'KermariaVpnQuicL3Active'
    successor = 'KermariaVpnTunnel' if edition == 'client' else 'KermariaVpnServerEngine'
    return {'schema': 'kermaria-production-migration-v1', 'delivery_target': 'PRODUCTION', 'version': '1.0.0',
        'target': 'RDC-07' if edition == 'client' else 'KERMARIA-SRV-25.home.bzh', 'edition': edition,
        'services': [{'name': old, 'executable': r'C:\Kermaria\engine.exe', 'commandLineSha256': 'a'*64}],
        'mapping': [{'old_service': old, 'successor_service': successor, 'retire_when': 'successor_healthy_and_rollback_verified'}],
        'source': {'clean': True, 'commit': 'b'*40}, 'evidence': {}}


class MigrationPlanTests(unittest.TestCase):
    def test_missing_and_external_gates_never_go(self):
        p = plan(); p['evidence']['approved_data_policy'] = {'status': 'BLOCKED_EXTERNAL', 'reason': 'rev3 authority absent'}
        r = m.evaluate(p)
        self.assertEqual(r['status'], 'NO_GO'); self.assertFalse(r['executionPerformed'])
        self.assertIn('BLOCKED_EXTERNAL', [item['status'] for item in r['matrix']])

    def test_fixture_green_is_not_production_green(self):
        p = plan(); p['evidence'] = {name: {'status': 'GREEN', 'scope': 'synthetic', 'sha256': 'a'*64} for name in m.REQUIRED}
        r = m.evaluate(p)
        self.assertEqual(r['status'], 'NO_GO')
        self.assertFalse(any(item['status'] == 'GREEN' for item in r['matrix'] if item['gate'] in m.REQUIRED))

    def test_protected_service_mapping_rejected(self):
        for name in ('SoftEther', 'SoftEtherVPN', 'RemoteAccess', 'SstpSvc', 'HTTP', 'W3SVC'):
            p = plan(); p['services'][0]['name'] = name; p['mapping'][0]['old_service'] = name
            with self.subTest(name=name), self.assertRaises(ValueError): m.evaluate(p)

    def test_retirement_before_health_rejected(self):
        p = plan(); p['mapping'][0]['retire_when'] = 'before_install'
        with self.assertRaises(ValueError): m.evaluate(p)

    def test_unknown_owner_and_duplicate_rejected(self):
        p = plan(); p['services'][0]['commandLineSha256'] = ''
        with self.assertRaises(ValueError): m.evaluate(p)
        p = plan(); p['mapping'].append(copy.deepcopy(p['mapping'][0]))
        with self.assertRaises(ValueError): m.evaluate(p)

    def test_443_unknown_or_8443_is_no_go(self):
        for report in ({}, {'strategy': 'dedicated_ip', 'address': '192.168.50.99', 'port': 8443}, {'strategy': 'stop_sstp', 'port': 443}):
            with self.subTest(report=report): self.assertEqual(m.port_coexistence(report)['status'], 'NO_GO')

    def test_real_socket_per_ip_coexistence_model_only(self):
        # Does not modify/test HTTP.sys, iplisten, SSTP, an interface or TCP443.
        with socket.socket() as first, socket.socket() as second:
            first.bind(('127.0.0.1', 0)); first.listen()
            second.bind(('127.0.0.2', first.getsockname()[1])); second.listen()
            for address in ('127.0.0.1', '127.0.0.2'):
                with socket.create_connection((address, first.getsockname()[1]), timeout=2): pass

    def test_wildcard_exclusive_socket_blocks_dedicated_model(self):
        with socket.socket() as occupied, socket.socket() as candidate:
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'): occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            occupied.bind(('0.0.0.0', 0)); occupied.listen()
            with self.assertRaises(OSError): candidate.bind(('127.0.0.2', occupied.getsockname()[1]))


class PostCleanupTests(unittest.TestCase):
    def test_new_plan_remains_no_go_and_9443_is_explicit(self):
        p = plan('server')
        p['schema'] = 'kermaria-production-postcleanup-plan-v2'
        p['post_cleanup'] = {'inventory_complete': True, 'services': [], 'preserved_state_unchanged': True,
            'residual_msi_072': {'detection_only': True, 'new_family_isolated': True, 'provenance_sha256': 'c'*64}}
        result = m.evaluate(p)
        self.assertEqual(result['status'], 'NO_GO')
        self.assertIn('legacy_msi_retirement', [x['gate'] for x in result['matrix']])
        self.assertIn('tcp9443_coexistence', [x['gate'] for x in result['matrix']])
        for port in (443, 8443):
            self.assertEqual(m.port_9443_coexistence({'port': port})['status'], 'NO_GO')
        p['post_cleanup']['services'] = ['KermariaVpnNativeGateway']
        with self.assertRaises(ValueError): m.evaluate(p)


if __name__ == '__main__': unittest.main(verbosity=2)
