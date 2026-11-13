/* LAB_ONLY: real queue/retirement and fake NDIS/adapter callbacks. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ndis_rx_worker_lab.h"
#include "ndis_receive_lab.h"
int KeGetCurrentIrql(void) { return 0; }
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease, const KVP_INSTANCE_ENTRY_LAB *entry)
{ (void)lease; (void)entry; return 0; }
int kvp_test_alloc_fail_after = -1;
static KVP_RX_RETIREMENT_LAB owner;
static KVP_ADAPTER_RESOURCES resources;
static int work_count, indications, completions, fail_adapter, fail_workitem, defer, pause_requested;
static ULONG max_total = 1514;
static NDIS_IO_WORKITEM_FUNCTION *pending_routine;
static PVOID pending_context;
static NDIS_HANDLE pending_item;
static int dummy_adapter;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static int link_allowed=1, link_refs;
BOOLEAN KvpDriverTrialRxEffectBegin(KVP_INSTANCE_ENTRY_LAB *entry)
{ assert(entry); if (!link_allowed) return 0; ++link_refs; return 1; }
VOID KvpDriverTrialRxEffectEnd(KVP_INSTANCE_ENTRY_LAB *entry)
{ assert(entry && link_refs==1); --link_refs; }
#endif
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE handle)
{
    assert(handle == &dummy_adapter);
    return fail_workitem ? NULL : malloc(1);
}
void NdisFreeIoWorkItem(NDIS_HANDLE item) { free(item); }
void NdisQueueIoWorkItem(NDIS_HANDLE item, NDIS_IO_WORKITEM_FUNCTION *routine, PVOID context)
{
    if (defer) { assert(!pending_item); pending_item=item; pending_routine=routine; pending_context=context; }
    else routine(context,item); /* Callback may free job before enqueue returns. */
}
BOOLEAN KvpAdapterCandidateWorkAcquire(KVP_INSTANCE_ENTRY_LAB *entry, KVP_ADAPTER_WORK_REF_LAB *ref)
{
    assert(entry && ref && !ref->adapter);
    if (fail_adapter) return 0;
    ++work_count; ref->owner_address=ref; ref->adapter=&dummy_adapter;
    ref->miniport=&dummy_adapter; ref->resources=&resources; return 1;
}
NDIS_STATUS KvpAdapterCandidateWorkFinish(KVP_ADAPTER_WORK_REF_LAB *ref, KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{
    assert(ref && ref->owner_address==ref && work_count>0);
    --work_count; memset(ref,0,sizeof(*ref));
    if (pause_requested && !work_count) { ticket->owner_address=ticket; ticket->miniport=&dummy_adapter; }
    return NDIS_STATUS_SUCCESS;
}
VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{
    if (ticket->miniport) {
        assert(ticket->owner_address==ticket && !work_count && !owner.worker_refs);
        ++completions;
    }
}
int KvpOidAcceptDestination(KVP_OID_STATE *state, const UCHAR *destination, const UCHAR *mac)
{ assert(state == &resources.oid && destination && mac); return 1; }
NDIS_STATUS KvpOidQuery(KVP_OID_STATE *state, NDIS_OID oid, VOID *buffer,
    ULONG capacity, UINT *written, UINT *needed)
{
    assert(state == &resources.oid && oid == OID_GEN_MAXIMUM_TOTAL_SIZE && capacity >= sizeof(max_total));
    *(ULONG *)buffer=max_total; *written=sizeof(max_total); *needed=0;
    return NDIS_STATUS_SUCCESS;
}
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length)
{ assert(state == &resources.oid && destination && length==60); }
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *state) { assert(state == &resources.oid); }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE pool, const UCHAR *frame, ULONG length)
{ assert(adapter==&dummy_adapter && pool==&resources && frame && length==60); ++indications; return NDIS_STATUS_SUCCESS; }
static void stage_and_acquire(KVP_RX_RETIREMENT_TICKET *stage, KVP_RX_RETIREMENT_WORKER_TICKET *worker)
{
    UCHAR frame[60]={0}; frame[0]=2;
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),stage)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,worker)==NDIS_STATUS_SUCCESS);
}
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_RX_RETIREMENT_TICKET stage; KVP_RX_RETIREMENT_WORKER_TICKET worker;
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}; int claimant;
    memset(&resources,0,sizeof(resources)); resources.rx_nbl_pool=&resources;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&dummy_adapter,id,mac)==NDIS_STATUS_SUCCESS);
    entry.candidate_paused=0;
    assert(KvpInstanceClaim(&registry,42,entry.generation,&claimant)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&claimant)==NDIS_STATUS_SUCCESS);
    stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(indications==1 && !owner.worker_refs && !owner.pending_stages && !work_count);
    max_total=59; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(indications==1); max_total=1514;
    fail_adapter=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_NOT_ACCEPTED);
    assert(!owner.worker_refs && !owner.pending_stages && !work_count); fail_adapter=0;
    fail_workitem=1; stage_and_acquire(&stage,&worker); pause_requested=1;
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_RESOURCES);
    assert(!owner.worker_refs && !owner.pending_stages && !work_count && completions==1);
    fail_workitem=0; pause_requested=0;
    stage_and_acquire(&stage,&worker); kvp_test_alloc_fail_after=0;
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_RESOURCES);
    kvp_test_alloc_fail_after=-1; assert(!owner.worker_refs && !owner.pending_stages);
    defer=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_NOT_ACCEPTED);
    {
        UCHAR other_frame[60]={0}; KVP_RX_RETIREMENT_TICKET other_stage;
        assert(KvpRxRetirementStage(&owner,other_frame,60,&other_stage)==NDIS_STATUS_SUCCESS);
        assert(KvpRxWorkerSubmit(&owner,&other_stage,&worker)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpRxRetirementDiscard(&owner,&other_stage)==NDIS_STATUS_SUCCESS);
    }
    pending_routine(pending_context,pending_item); pending_item=NULL;
    assert(indications==2 && !work_count && !owner.worker_refs);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* Link revoked after submission but before deferred worker starts. */
    defer=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    link_allowed=0;
    pending_routine(pending_context,pending_item); pending_item=NULL;
    assert(indications==2 && !link_refs && !work_count && !owner.worker_refs);
    link_allowed=1;
#endif
    defer=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(work_count==1 && pending_item && owner.worker_refs==1);
    KvpRxRetirementSeal(&owner); pause_requested=1;
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    pending_routine(pending_context,pending_item); pending_item=NULL;
    assert(indications==2 && completions==2 && !work_count);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: fake NDIS work item immediate/deferred, rollback and Pause completion");
    return 0;
}
