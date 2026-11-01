#include "../kvp_service_auth_lab.h"
#include <assert.h>
#include <stdio.h>
static int step, fail_at, irql, calls;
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
BOOLEAN SeAccessCheck(SECURITY_DESCRIPTOR *d,PSECURITY_SUBJECT_CONTEXT s,BOOLEAN locked,ACCESS_MASK wanted,ACCESS_MASK prev,void *priv,GENERIC_MAPPING *map,int mode,ACCESS_MASK *granted,NTSTATUS *status)
{
    assert(d && s && locked && wanted==FILE_READ_DATA && prev==0 && !priv && map && mode==UserMode);
    assert(subs[0]==80 && subs[1]==2852719337U && subs[2]==3089459185U && subs[3]==2470710628U && subs[4]==3527147677U && subs[5]==3026622714U);
    ++calls; *granted = s->authorized ? FILE_READ_DATA : 0; *status = s->authorized ? 0 : STATUS_ACCESS_DENIED;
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
    puts("OK: explicit service SID check wiring and failure injection with stubs only"); return 0;
}
