/* LAB_ONLY: real owner/session/worker with a queued fake NDIS callback.
 * No real adapter, driver, scheduler, or receive indication is exercised. */
#include "ndis_rx_worker_lab.h"
#include "ndis_receive_lab.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int kvp_test_alloc_fail_after=-1;
static ULONG64 fake_time=100;
static KVP_ADAPTER_RESOURCES resources;
static NDIS_IO_WORKITEM_FUNCTION *pending_routine;
static PVOID pending_context;
static NDIS_HANDLE pending_item;
static int adapter, work_count, indications, oid_calls;
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return fake_time; }
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE h) { assert(h==&adapter); return malloc(1); }
void NdisFreeIoWorkItem(NDIS_HANDLE h) { free(h); }
void NdisQueueIoWorkItem(NDIS_HANDLE h,NDIS_IO_WORKITEM_FUNCTION *routine,PVOID context)
{ assert(!pending_item); pending_item=h; pending_routine=routine; pending_context=context; }
BOOLEAN KvpAdapterCandidateWorkAcquire(KVP_INSTANCE_ENTRY_LAB *entry,KVP_ADAPTER_WORK_REF_LAB *ref)
{ assert(entry && ref && !ref->adapter); ++work_count; ref->owner_address=ref; ref->adapter=&adapter; ref->miniport=&adapter; ref->resources=&resources; return (BOOLEAN)1; }
NDIS_STATUS KvpAdapterCandidateWorkFinish(KVP_ADAPTER_WORK_REF_LAB *ref,KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{ assert(ref && ref->owner_address==ref && work_count==1); --work_count; memset(ref,0,sizeof(*ref)); (void)ticket; return NDIS_STATUS_SUCCESS; }
VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *ticket) { assert(!ticket->miniport); }
NDIS_STATUS KvpOidQuery(KVP_OID_STATE *state,NDIS_OID oid,VOID *buffer,ULONG capacity,UINT *written,UINT *needed)
{ (void)state;(void)oid;(void)buffer;(void)capacity;(void)written;(void)needed; ++oid_calls; return NDIS_STATUS_NOT_ACCEPTED; }
int KvpOidAcceptDestination(KVP_OID_STATE *state,const UCHAR *dest,const UCHAR *mac)
{ (void)state;(void)dest;(void)mac; assert(0); return 0; }
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state,const UCHAR dest[6],ULONG length)
{ (void)state;(void)dest;(void)length; assert(0); }
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *state) { (void)state; assert(0); }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE a,NDIS_HANDLE pool,const UCHAR *frame,ULONG length)
{ (void)a;(void)pool;(void)frame;(void)length; ++indications; return NDIS_STATUS_SUCCESS; }
int main(int argc,char **argv)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB binding; KVP_SESSION_STATE_LAB session;
    KVP_RX_RETIREMENT_LAB owner; KVP_RX_RETIREMENT_TICKET stage;
    KVP_RX_RETIREMENT_WORKER_TICKET worker;
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3},frame[60]={2};
    ULONG64 deadline=0,claim_generation=0;
    assert(argc==2); resources.rx_nbl_pool=&resources;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&binding,&registry);
    assert(KvpFileBindingBind(&binding,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPrepareActive(&owner)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingTransferActiveCandidate(&binding,&session,&owner,&claim_generation)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementAdoptTransferred(&owner,&registry,42,entry.generation,claim_generation)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&stage)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(pending_item && work_count==1 && owner.worker_refs==1);
    if (strcmp(argv[1],"expire")==0) fake_time=deadline;
    else if (strcmp(argv[1],"revoke")==0) assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    else if (strcmp(argv[1],"pause")==0) KvpDataCandidateStopByInstance(&entry);
    else assert(0);
    /* Queue callback starts only after the admission was invalidated. */
    pending_routine(pending_context,pending_item); pending_item=NULL;
    assert(indications==0 && oid_calls==0 && work_count==0 && owner.worker_refs==0 && owner.pending_stages==0);
    KvpRxRetirementSeal(&owner); assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    assert(KvpFileBindingStop(&binding)==NDIS_STATUS_SUCCESS);
    (void)KvpSessionStateRevoke(&session);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session); KvpFileBindingDestroy(&binding);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    printf("LAB_ONLY: callback apres %s ne fait aucune indication; NDIS simule\n",argv[1]);
    return 0;
}
