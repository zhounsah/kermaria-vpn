/* LAB_ONLY: active claim is transferred, initialized, published and retired.
 * No control dispatch, FILE_OBJECT, NDIS work item or real PnP is exercised. */
#include "kvp_rx_retirement_lab.h"
#include "kvp_session_state_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
typedef struct {
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB file, next;
    KVP_SESSION_STATE_LAB session;
    KVP_RX_RETIREMENT_LAB owner;
    int adapter;
} FIXTURE;
static void prepare(FIXTURE *f)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3};
    ULONG64 deadline;
    memset(f,0,sizeof(*f));
    assert(KvpInstanceRegistryInitialize(&f->registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&f->entry);
    assert(KvpInstancePublishWithIdentity(&f->registry,&f->entry,42,&f->adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&f->entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&f->file,&f->registry);
    KvpFileBindingInitialize(&f->next,&f->registry);
    assert(KvpFileBindingBind(&f->file,42,f->entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&f->session,&f->file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&f->session,id,mac,42,f->entry.generation,
        org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
}
static void finish(FIXTURE *f)
{
    assert(KvpRxRetirementPhase(&f->owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&f->owner);
    KvpSessionStateDestroy(&f->session);
    KvpFileBindingDestroy(&f->file);
    KvpFileBindingDestroy(&f->next);
    assert(KvpInstanceWithdrawAndDrain(&f->registry,&f->entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&f->registry);
}
int main(void)
{
    FIXTURE f;
    ULONG64 serial;
    KVP_SESSION_RESERVATION_LAB reservation;
    prepare(&f);
    assert(KvpRxRetirementPrepareActive(&f.owner)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&serial)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementAdoptTransferred(&f.owner,&f.registry,42,f.entry.generation,serial)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementDestroyPrepared(&f.owner)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpDataCandidatePublish(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateTxAcquire(&f.entry,&reservation)); KvpDataCandidateTxRelease(&reservation);
    assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&f.owner);
    assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingBind(&f.next,42,f.entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&f.next)==NDIS_STATUS_SUCCESS);
    finish(&f);

    prepare(&f);
    assert(KvpRxRetirementPrepareActive(&f.owner)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&serial)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementDestroyPrepared(&f.owner)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.next);
    assert(KvpInstanceWithdrawAndDrain(&f.registry,&f.entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&f.registry);

    prepare(&f);
    assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&serial)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitializeTransferred(&f.owner,&f.registry,42,f.entry.generation,serial)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&f.session)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&f.owner);
    assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingBind(&f.next,42,f.entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&f.next)==NDIS_STATUS_SUCCESS);
    finish(&f);
    prepare(&f);
    assert(KvpRxRetirementPrepareActive(&f.owner)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&serial)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementAbortPreparedTransferred(&f.owner,&f.registry,42,
        f.entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&f.owner)==KVP_RX_RETIRE_DONE);
    assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingBind(&f.next,42,f.entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&f.next)==NDIS_STATUS_SUCCESS);
    finish(&f);
    puts("LAB_ONLY: owner transfere publie puis retraite; echec Publish libere claim");
    return 0;
}
