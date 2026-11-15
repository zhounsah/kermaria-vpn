"""Guarded post-cleanup transaction coordinator. No default OS adapter.

An adapter must provide durable protected journal writes, independent guard and
SCM ownership checks. This module never invokes MSI or legacy-service actions.
The contract alone does not qualify an adapter or authorize deployment.
"""
from __future__ import annotations
from typing import Protocol
from plan import FreshPlan, fresh_install_plan, SUCCESSORS


class Backend(Protocol):
    def guard(self, plan: FreshPlan, phase: str) -> None: ...
    def write_journal(self, event: str, service: str) -> None: ...
    def assert_absent(self, service: str) -> None: ...
    def create_manual(self, service: str) -> None: ...
    def assert_owned(self, service: str) -> None: ...
    def start(self, service: str) -> None: ...
    def health(self) -> None: ...
    def stop(self, service: str) -> None: ...
    def delete(self, service: str) -> None: ...


def install(plan: FreshPlan, backend: Backend) -> None:
    fresh_install_plan(plan)
    backend.guard(plan, 'initial')
    backend.write_journal('begin', '')
    for name in sorted(SUCCESSORS):
        backend.guard(plan, 'before_create')
        backend.assert_absent(name)
        backend.write_journal('create_intent', name)
        # A crash/error after this point leaves an ambiguous intent; recovery
        # must independently establish ownership. Never guess or auto-delete.
        backend.create_manual(name)
        backend.assert_owned(name)
        backend.write_journal('created', name)
    for name in sorted(SUCCESSORS):
        backend.guard(plan, 'before_start')
        backend.assert_owned(name)
        backend.write_journal('start_intent', name)
        backend.start(name)
        backend.write_journal('started', name)
    backend.health()
    backend.write_journal('health_verified', '')


def rollback_created(plan: FreshPlan, backend: Backend, created: tuple[str, ...]) -> None:
    fresh_install_plan(plan)
    if not isinstance(created, tuple) or len(set(created)) != len(created) or not set(created) <= SUCCESSORS:
        raise ValueError('invalid transaction-owned services')
    backend.guard(plan, 'rollback')
    for name in reversed(created):
        backend.assert_owned(name)
        backend.write_journal('stop_intent', name)
        backend.stop(name)
        backend.assert_owned(name)
        backend.write_journal('delete_intent', name)
        backend.delete(name)
        backend.write_journal('deleted', name)
