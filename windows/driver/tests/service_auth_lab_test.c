#include "../kvp_service_auth_lab.h"
#include <assert.h>
#include <stdio.h>
static int step, fail_at, irql, calls, locked, locks, unlocks;
static int override_result, returned_allowed, returned_status, returned_grant;
static int captured, released, token_authorized, process_a, process_b, thread_a, thread_b;
static PEPROCESS requestor_process, current_process;
static PETHREAD current_thread;
static ULONG subs[6];
static NTSTATUS next(void) { return ++step == fail_at ? -1 : 0; }
int KeGetCurrentIrql(void) { return irql; }
NTSTATUS RtlInitializeSid(PSID s,SID_IDENTIFIER_AUTHORITY *a,unsigned char n) { assert(s && a->Value[5]==5 && n==6); return next(); }
ULONG *RtlSubAuthoritySid(PSID s,ULONG n) { assert(s && n<6); return &subs[n]; }
NTSTATUS RtlCreateAcl(PACL a,ULONG n,ULONG r) { assert(a && n>=64 && r==ACL_REVISION); return next(); }
NTSTATUS RtlAddAccessAllowedAce(PACL a,ULONG r,ACCESS_MASK m,PSID s) { assert(a && r==ACL_REVISION && m==FILE_READ_DATA && s); return next(); }
NTSTATUS RtlCreateSecurityDescriptor(SECURITY_DESCRIPTOR *d,ULONG r) { assert(d && r==SECURITY_DESCRIPTOR_REVISION); return next(); }
NTSTATUS RtlSetOwnerSecurityDescriptor(SECURITY_DESCRIPTOR *d,PSID s,BOOLEAN b) { assert(d && s && !b); return next(); }
NTSTATUS RtlSetGroupSecurityDescriptor(SECURITY_DESCRIPTOR *d,PSID s,BOOLEAN b) { assert(d && s && !b); return next(); }
NTSTATUS RtlSetDaclSecurityDescriptor(SECURITY_DESCRIPTOR *d,BOOLEAN p,PACL a,BOOLEAN b) { assert(d && p && a && !b); return next(); }
void SeLockSubjectContext(PSECURITY_SUBJECT_CONTEXT s) { assert(s && !locked); locked=1; ++locks; }
void SeUnlockSubjectContext(PSECURITY_SUBJECT_CONTEXT s) { assert(s && locked); locked=0; ++unlocks; }
void SeCaptureSubjectContext(PSECURITY_SUBJECT_CONTEXT s) { assert(s); ++captured; s->authorized=token_authorized; }
void SeReleaseSubjectContext(PSECURITY_SUBJECT_CONTEXT s) { assert(s && !locked); ++released; }
PEPROCESS IoGetRequestorProcess(PIRP irp) { assert(irp); return requestor_process; }
PEPROCESS PsGetCurrentProcess(void) { return current_process; }
PETHREAD PsGetCurrentThread(void) { return current_thread; }
BOOLEAN SeAccessCheck(SECURITY_DESCRIPTOR *d,PSECURITY_SUBJECT_CONTEXT s,BOOLEAN locked,ACCESS_MASK wanted,ACCESS_MASK prev,void *priv,GENERIC_MAPPING *map,int mode,ACCESS_MASK *granted,NTSTATUS *status)
{
    assert(d && s && locked && wanted==FILE_READ_DATA && prev==0 && !priv && map && mode==UserMode);
    assert(locks == unlocks + 1);
    assert(subs[0]==80 && subs[1]==2852719337U && subs[2]==3089459185U && subs[3]==2470710628U && subs[4]==3527147677U && subs[5]==3026622714U);
    ++calls;
    if (override_result) { *granted=(ACCESS_MASK)returned_grant; *status=returned_status; return (BOOLEAN)returned_allowed; }
    *granted = s->authorized ? FILE_READ_DATA : 0; *status = s->authorized ? 0 : STATUS_ACCESS_DENIED;
    return (BOOLEAN)s->authorized;
}
int main(void)
{
    SECURITY_SUBJECT_CONTEXT yes={1}, no={0};
    assert(!KvpServiceSubjectAllowedLab(NULL));
    irql=1; assert(!KvpServiceSubjectAllowedLab(&yes)); irql=0;
    for(fail_at=1; fail_at<=7; ++fail_at) { step=0; assert(!KvpServiceSubjectAllowedLab(&yes)); }
    fail_at=0; step=0; assert(!KvpServiceSubjectAllowedLab(&no));
    step=0; assert(KvpServiceSubjectAllowedLab(&yes)); assert(calls==2);
    /* A partial or contradictory security-manager result never authorizes. */
    override_result=1; returned_allowed=1; returned_status=0; returned_grant=0;
    step=0; assert(!KvpServiceSubjectAllowedLab(&yes));
    returned_grant=FILE_READ_DATA; returned_status=STATUS_ACCESS_DENIED;
    step=0; assert(!KvpServiceSubjectAllowedLab(&yes));
    returned_allowed=0; returned_status=0;
    step=0; assert(!KvpServiceSubjectAllowedLab(&yes));
    assert(!locked && locks==5 && unlocks==locks);
    override_result=0;
    {
        IRP irp={0};
        irp.RequestorMode=UserMode;
        assert(!KvpServiceIrpAllowedLab(NULL));
        assert(!KvpServiceIrpAllowedLab(&irp)); /* no originating thread */
        irp.Tail.Overlay.Thread=&thread_a; current_thread=&thread_b;
        requestor_process=&process_a; current_process=&process_a;
        assert(!KvpServiceIrpAllowedLab(&irp)); /* same process, different impersonating thread */
        current_thread=&thread_a;
        requestor_process=NULL;
        assert(!KvpServiceIrpAllowedLab(&irp)); /* no originating process */
        requestor_process=&process_a; current_process=&process_b;
        assert(!KvpServiceIrpAllowedLab(&irp)); /* wrong execution context */
        current_process=&process_a;
        irp.RequestorMode=KernelMode;
        assert(!KvpServiceIrpAllowedLab(&irp));
        irp.RequestorMode=UserMode;
        irql=1; assert(!KvpServiceIrpAllowedLab(&irp)); irql=0;
        assert(captured==0 && released==0);
        token_authorized=0; step=0; assert(!KvpServiceIrpAllowedLab(&irp));
        token_authorized=1; step=0; assert(KvpServiceIrpAllowedLab(&irp));
        assert(captured==2 && released==2 && !locked && locks==unlocks);
    }
    puts("OK: service SID, IRP provenance, subject capture and lock pairing with stubs only"); return 0;
}
