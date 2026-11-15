import unittest
from plan import FreshPlan, LEGACY, SUCCESSORS
from executor import install, rollback_created


class FakeBackend:
    def __init__(self, fail=None): self.events=[]; self.owned=set(); self.fail=fail
    def record(self, op, value):
        self.events.append((op,value))
        if self.fail == (op,value): raise RuntimeError('injected')
    def guard(self, p, phase): self.record('guard',phase)
    def write_journal(self, event, service): self.record(event,service)
    def assert_absent(self, name):
        self.record('absent',name)
        if name in self.owned: raise RuntimeError('already exists')
    def create_manual(self, name): self.record('create',name); self.owned.add(name)
    def assert_owned(self, name):
        self.record('owned',name)
        if name not in self.owned: raise RuntimeError('not owned')
    def start(self, name): self.record('start',name)
    def health(self): self.record('health','')
    def stop(self, name): self.record('stop',name)
    def delete(self, name): self.record('delete',name); self.owned.remove(name)


class ExecutorTests(unittest.TestCase):
    def setUp(self): self.plan=FreshPlan('TEST-SERVER','1.0.0','a'*64,'b'*64,'c'*64,tuple(SUCCESSORS),tuple(LEGACY))
    def test_install_records_intent_and_only_creates_new_services(self):
        fake=FakeBackend();install(self.plan,fake)
        self.assertEqual(fake.owned,set(SUCCESSORS))
        for name in SUCCESSORS:
            self.assertLess(fake.events.index(('create_intent',name)),fake.events.index(('create',name)))
            self.assertLess(fake.events.index(('created',name)),fake.events.index(('start',name)))
        self.assertEqual(fake.events[-1],('health_verified',''))
        self.assertFalse(any(name in LEGACY for _,name in fake.events))
    def test_guard_failure_prevents_mutation(self):
        fake=FakeBackend(('guard','initial'))
        with self.assertRaises(RuntimeError): install(self.plan,fake)
        self.assertFalse(fake.owned)
    def test_journal_failure_stops_before_creation(self):
        name=sorted(SUCCESSORS)[0];fake=FakeBackend(('create_intent',name))
        with self.assertRaises(RuntimeError): install(self.plan,fake)
        self.assertFalse(fake.owned)
    def test_rollback_requires_ownership_and_never_touches_legacy(self):
        fake=FakeBackend();name=sorted(SUCCESSORS)[0]
        with self.assertRaises(RuntimeError): rollback_created(self.plan,fake,(name,))
        self.assertNotIn(('delete',name),fake.events)
        fake.owned.add(name);rollback_created(self.plan,fake,(name,));self.assertNotIn(name,fake.owned)
        with self.assertRaises(ValueError): rollback_created(self.plan,fake,(next(iter(LEGACY)),))


if __name__ == '__main__': unittest.main()
