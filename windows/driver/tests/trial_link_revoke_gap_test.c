/* LAB_ONLY counterexample: real lease/session and link-owner source with
 * fake NDIS. Active link is injected only because actual Admit is denied. */
#include "kvp_session_state_lab.h"
#include "ndis_link_owner_trial_lab.h"
#include <assert.h>
#include <stdio.h>

static NDIS_TIMER_FUNCTION *callback;
static PVOID callback_context;
static int timer_token, indications, last_state, miniport, revocations;
static KVP_LINK_OWNER_TRIAL_LAB *bound_link;
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
NDIS_STATUS NdisAllocateTimerObject(NDIS_HANDLE h, NDIS_TIMER_CHARACTERISTICS *c, NDIS_HANDLE *out)
{ assert(h==&miniport); callback=c->TimerFunction; callback_context=c->FunctionContext; *out=&timer_token; return NDIS_STATUS_SUCCESS; }
BOOLEAN NdisSetTimerObject(NDIS_HANDLE h, LARGE_INTEGER due, long period, PVOID p)
{ assert(h==&timer_token && due.QuadPart<0 && period>0 && !p); return 0; }
BOOLEAN NdisCancelTimerObject(NDIS_HANDLE h) { assert(h==&timer_token); return 1; }
void NdisFreeTimerObject(NDIS_HANDLE h) { assert(h==&timer_token); }
NDIS_STATUS KvpNdisIndicateLinkStateLab(NDIS_HANDLE h, BOOLEAN connected)
{ assert(h==&miniport); ++indications; last_state=connected; return NDIS_STATUS_SUCCESS; }
VOID KvpDriverTrialSessionRevoked(KVP_INSTANCE_ENTRY_LAB *entry)
{ assert(entry && bound_link); ++revocations; KvpLinkOwnerTrialSessionRevoked(bound_link); }

int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB file, successor_file; KVP_SESSION_STATE_LAB session, successor;
    KVP_SESSION_RESERVATION_LAB reservation = {0};
    KVP_LINK_OWNER_TRIAL_LAB link;
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, org[16]={2}, nonce[16]={3};
    ULONG64 deadline=0, checked_deadline=0; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateTxAcquire(&entry,&reservation));
    assert(KvpDataCandidateMatchReadinessTrial(&session,&entry,42,entry.generation,
        entry.candidate_epoch,nonce,&checked_deadline) && checked_deadline==deadline);
    assert(!KvpDataCandidateMatchReadinessTrial(&session,&entry,42,entry.generation,
        entry.candidate_epoch+1,nonce,&checked_deadline) && !checked_deadline);
    nonce[0]=9;
    assert(!KvpDataCandidateMatchReadinessTrial(&session,&entry,42,entry.generation,
        entry.candidate_epoch,nonce,&checked_deadline) && !checked_deadline);
    nonce[0]=3;
    KvpDataCandidateTxRelease(&reservation);
    assert(KvpLinkOwnerTrialInitialize(&link,&miniport)==NDIS_STATUS_SUCCESS);
    bound_link=&link;
    assert(KvpLinkOwnerTrialResume(&link));
    assert(!KvpLinkOwnerTrialAdmit(&link,deadline));
    /* Test-only injection to exercise the revocation bridge while real Admit
     * remains hard-denied; this is not a real NDIS link. */
    NdisAcquireSpinLock(&link.lock);
    link.active=1; link.epoch=1; link.deadline=deadline; link.last_time=100;
    NdisReleaseSpinLock(&link.lock);
    callback(NULL,callback_context,NULL,NULL);
    assert(indications==1 && last_state==1);
    assert(!KvpLinkOwnerTrialRevocationDrained(&link));
    /* This is the same session revocation used by the KVX1 path. */
    assert(KvpDataCandidateTxAcquire(&entry,&reservation));
    assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    assert(!KvpDataCandidateMatchReadinessTrial(&session,&entry,42,entry.generation,
        entry.candidate_epoch,nonce,&checked_deadline) && !checked_deadline);
    KvpDataCandidateTxRelease(&reservation);
    assert(!KvpDataCandidateTxAcquire(&entry,&reservation));
    assert(revocations==1 && link.active==0);
    assert(!KvpLinkOwnerTrialRevocationDrained(&link));
    callback(NULL,callback_context,NULL,NULL);
    assert(indications==2 && last_state==0);
    assert(KvpLinkOwnerTrialRevocationDrained(&link));
    /* Repeated stale revocation cannot notify the link owner twice. */
    assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    assert(revocations==1);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&successor_file,&registry);
    assert(KvpFileBindingBind(&successor_file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&successor,&successor_file)==NDIS_STATUS_SUCCESS);
    nonce[0]=4;
    assert(KvpSessionStateActivate(&successor,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&successor)==NDIS_STATUS_SUCCESS);
    NdisAcquireSpinLock(&link.lock); link.active=1; ++link.epoch; link.deadline=deadline; NdisReleaseSpinLock(&link.lock);
    callback(NULL,callback_context,NULL,NULL);
    assert(indications==3 && last_state==1);
    KvpDataCandidateUnpublish(&session); /* late call for old FILE_OBJECT */
    assert(link.active && revocations==1 && entry.candidate_session==&successor);
    assert(KvpSessionStateRevoke(&successor)==NDIS_STATUS_SUCCESS && revocations==2 && !link.active);
    callback(NULL,callback_context,NULL,NULL);
    assert(indications==4 && last_state==0);
    KvpLinkOwnerTrialDestroy(&link);
    assert(KvpSessionStateDrainControlOnly(&successor)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&successor);
    assert(KvpFileBindingClose(&successor_file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&successor_file);
    KvpSessionStateDestroy(&session);
    KvpFileBindingDestroy(&file);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: revoke session invalide lien injecte avant depublier; indication timer simulee");
    return 0;
}
