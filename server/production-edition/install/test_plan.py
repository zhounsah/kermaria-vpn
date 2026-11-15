import unittest
from dataclasses import replace
from plan import Legacy, Plan, rollback_plan, validate_and_plan, FreshPlan, fresh_install_plan, fresh_rollback_plan, LEGACY, SUCCESSORS


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.old = Legacy("KermariaVpnNativeGateway", "a" * 64, "KermariaVpnServerEngine", "running", "manual")
        self.plan = Plan("clone.example", "1.0.0", "b" * 64, "c" * 64, (self.old,), (self.old.successor,))

    def test_order_and_rollback_never_restore_data(self):
        steps = validate_and_plan(self.plan)
        self.assertEqual([s.operation for s in steps], ["verify_guard", "create_manual", "stop_legacy", "start_successor", "verify_health"])
        rollback = rollback_plan(self.plan)
        self.assertEqual([s.operation for s in rollback], ["verify_guard", "stop_new", "delete_new", "restart_legacy"])
        self.assertTrue(all(s.service in ("", self.old.name, self.old.successor) for s in steps + rollback))
        self.assertIn("no journal restore", rollback[-1].condition)

    def test_stopped_legacy_not_started_on_rollback(self):
        plan = replace(self.plan, legacy=(replace(self.old, original_state="stopped"),))
        self.assertNotIn("restart_legacy", [s.operation for s in rollback_plan(plan)])
        self.assertNotIn("stop_legacy", [s.operation for s in validate_and_plan(plan)])

    def test_reject_protected_and_uninventoried_services(self):
        for name in ("HTTP", "RemoteAccess", "SstpSvc", "W3SVC", "WAS", "IISADMIN", "SoftEther", "KermariaVpnSoftEther", "KermariaVpnOther", "kermariavpnnativegateway"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_and_plan(replace(self.plan, legacy=(replace(self.old, name=name),)))

    def test_reject_missing_and_ambiguous_inputs(self):
        cases = [replace(self.plan, legacy=()), replace(self.plan, legacy=(self.old, self.old)),
                 replace(self.plan, successors_absent=()), replace(self.plan, successors_absent=(self.old.successor, self.old.successor)),
                 replace(self.plan, package_sha256="x" * 64), replace(self.plan, receipt_sha256=""),
                 replace(self.plan, legacy=(replace(self.old, command_sha256=""),)),
                 replace(self.plan, legacy=(replace(self.old, successor="W3SVC"),)),
                 replace(self.plan, legacy=(replace(self.old, successor="KermariaVpnServerCrl"),), successors_absent=("KermariaVpnServerCrl",)),
                 replace(self.plan, legacy=(replace(self.old, original_state="unknown"),)),
                 replace(self.plan, legacy=(replace(self.old, start_mode="disabled"),))]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                validate_and_plan(case)

    def test_multiple_legacy_roles_share_only_one_successor_and_keep_start_state(self):
        rows = (self.old,
                Legacy('KermariaVpnQuicL3Active', 'd' * 64, self.old.successor, 'stopped', 'manual'),
                Legacy('KermariaVpnControlApiCandidate', 'e' * 64, 'KermariaVpnServerManagement', 'running', 'automatic'),
                Legacy('KermariaVpnControlApiProdStandby', 'f' * 64, 'KermariaVpnServerManagement', 'stopped', 'disabled'),
                Legacy('KermariaVpnCrlCandidate', '1' * 64, 'KermariaVpnServerCrl', 'running', 'automatic'))
        plan = replace(self.plan, legacy=rows, successors_absent=tuple(sorted({row.successor for row in rows})))
        steps = validate_and_plan(plan)
        self.assertEqual(len([s for s in steps if s.operation == 'create_manual']), 3)
        self.assertEqual({s.service for s in steps if s.operation == 'stop_legacy'}, {row.name for row in rows if row.original_state == 'running'})
        self.assertEqual({s.service for s in rollback_plan(plan) if s.operation == 'restart_legacy'}, {row.name for row in rows if row.original_state == 'running'})
        self.assertTrue(all(s.operation != 'delete_legacy' for s in steps + rollback_plan(plan)))


class FreshInstallTests(unittest.TestCase):
    def test_no_old_service_operation_and_exact_absence(self):
        p = FreshPlan('KERMARIA-SRV-25', '1.0.0', 'a'*64, 'b'*64, 'c'*64, tuple(SUCCESSORS), tuple(LEGACY))
        operations = [s.operation for s in fresh_install_plan(p) + fresh_rollback_plan(p)]
        self.assertNotIn('stop_legacy', operations)
        self.assertNotIn('restart_legacy', operations)
        self.assertNotIn('remove_msi', operations)
        for bad in (replace(p, legacy_absent=()), replace(p, successors_absent=()), replace(p, inventory_sha256='')):
            with self.assertRaises(ValueError): fresh_install_plan(bad)


if __name__ == "__main__":
    unittest.main()
