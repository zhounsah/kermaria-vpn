/* LAB_ONLY: real queue/retirement and fake NDIS/adapter callbacks. */
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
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
static NDIS_IO_WORKITEM_FUNCTION *pending_routine;
static PVOID pending_context;
static NDIS_HANDLE pending_item;
static int dummy_adapter;
static int pause_on_allocate;
static atomic_int halt_done;
static pthread_mutex_t indication_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t indication_cond = PTHREAD_COND_INITIALIZER;
static int block_indication, indication_entered, release_indication;
static void *run_pending(void *unused)
{
    (void)unused;
    pending_routine(pending_context, pending_item);
    return NULL;
}
static KVP_INSTANCE_REGISTRY_LAB *halt_registry;
static KVP_INSTANCE_ENTRY_LAB *halt_entry;
static void *fake_halt(void *unused) { (void)unused; assert(KvpInstanceWithdrawAndDrain(halt_registry,halt_entry)==NDIS_STATUS_SUCCESS); atomic_store(&halt_done,1); return NULL; }
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE handle)
{
    assert(handle == &dummy_adapter);
    if (pause_on_allocate) { assert(work_count==1); pause_requested=1; }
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
    assert(state == &resources.oid && oid == OID_GEN_MAXIMUM_TOTAL_SIZE && capacity >= sizeof(ULONG));
    *(ULONG *)buffer=1514; *written=sizeof(ULONG); *needed=0;
    return NDIS_STATUS_SUCCESS;
}
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length)
{ assert(state == &resources.oid && destination && length==60); }
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *state) { assert(state == &resources.oid); }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE pool, const UCHAR *frame, ULONG length)
{
    assert(adapter==&dummy_adapter && pool==&resources && frame && length==60);
    assert(pthread_mutex_lock(&indication_lock)==0);
    ++indications;
    if (block_indication) {
        indication_entered=1;
        assert(pthread_cond_broadcast(&indication_cond)==0);
        while (!release_indication) assert(pthread_cond_wait(&indication_cond,&indication_lock)==0);
    }
    assert(pthread_mutex_unlock(&indication_lock)==0);
    return NDIS_STATUS_SUCCESS;
}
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
    /* Pause arrives after the fake adapter admission, before enqueue. An
     * inline callback finishes the already admitted item and completes once. */
    pause_on_allocate=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(indications==1 && completions==1 && !work_count && !owner.worker_refs);
    pause_on_allocate=0; pause_requested=0;
    /* New ordering: the actual worker is inside the indication stub when
     * Pause is requested. PauseComplete must wait for indication return and
     * both adapter/worker references to drain. No Windows scheduler involved. */
    defer=1; block_indication=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    {
        pthread_t rx;
        assert(pthread_create(&rx,NULL,run_pending,NULL)==0);
        assert(pthread_mutex_lock(&indication_lock)==0);
        while (!indication_entered) assert(pthread_cond_wait(&indication_cond,&indication_lock)==0);
        pause_requested=1;
        assert(indications==2 && completions==1 && work_count==1 && owner.worker_refs==1);
        release_indication=1;
        assert(pthread_cond_broadcast(&indication_cond)==0);
        assert(pthread_mutex_unlock(&indication_lock)==0);
        assert(pthread_join(rx,NULL)==0);
    }
    pending_item=NULL; block_indication=0; pause_requested=0;
    assert(indications==2 && completions==2 && !work_count && !owner.worker_refs);
    puts("LAB_ONLY: Pause attend le retour de l'indication RX bloquee");
    /* Queue one callback, then pretend Halt withdraws PnP. The real registry
     * waits for the retirement worker pin; no real NDIS Halt is invoked. */
    defer=1; stage_and_acquire(&stage,&worker);
    assert(KvpRxWorkerSubmit(&owner,&stage,&worker)==NDIS_STATUS_SUCCESS);
    assert(work_count==1 && pending_item && owner.worker_refs==1);
    halt_registry=&registry; halt_entry=&entry;
    { pthread_t halt; assert(pthread_create(&halt,NULL,fake_halt,NULL)==0);
      for (;;) { int published; NdisAcquireSpinLock(&registry.lock); published=entry.published;
        NdisReleaseSpinLock(&registry.lock); if(!published) break; sched_yield(); }
      assert(!atomic_load(&halt_done));
      KvpRxRetirementSeal(&owner); pause_requested=1;
      assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
      pending_routine(pending_context,pending_item); pending_item=NULL;
      assert(pthread_join(halt,NULL)==0 && atomic_load(&halt_done));
    }
    assert(indications==2 && completions==3 && !work_count && !owner.worker_refs);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: Pause apres admission et retrait PnP bloque par worker sous doublures"); return 0;
}
