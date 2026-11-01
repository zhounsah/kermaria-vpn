/* LAB_ONLY: exact extracted miniport code plus real RX copy helper; fake NDIS,
 * FILE_OBJECT rundown and scheduler. No actual driver or network interface. */
#include "ndis_data_candidate_lab.h"
#include "ndis_receive_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { int signaled; } KEVENT;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle;
    KVP_ADAPTER_RESOURCES resources;
    UCHAR current_mac[6], instance_id[16];
    NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained;
    ULONG sends_active;
    BOOLEAN stopping, removed, pause_pending;
    KVP_INSTANCE_ENTRY_LAB instance_entry;
} KVP_ADAPTER_CONTEXT;
#define IO_NO_INCREMENT 0
static void KeClearEvent(KEVENT *event) { event->signaled=0; }
static void KeSetEvent(KEVENT *event,int increment,int wait)
{ (void)increment; (void)wait; event->signaled=1; }
static KVP_ADAPTER_CONTEXT *adapter;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_FILE_BINDING_LAB file;
static KVP_SESSION_STATE_LAB session;
static EX_RUNDOWN_REF dispatches;
static atomic_int completion_count, irp_completed, freed;
static int mismatch;
typedef struct { int completed; } TEST_IRP;
static void IoCompleteRequest(TEST_IRP *irp)
{
    assert(irp && !irp->completed);
    irp->completed=1;
    atomic_store(&irp_completed,1);
}
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=100; return 100; }
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *entry,KVP_ADAPTER_DATA_VIEW_LAB *view)
{
    assert(entry==&adapter->instance_entry); memset(view,0,sizeof(*view));
    view->resources=&adapter->resources; view->miniport=adapter->miniport_handle;
    view->luid=entry->luid; view->generation=entry->generation;
    memcpy(view->instance_id,entry->instance_id,16); memcpy(view->mac,entry->mac,6);
    if (mismatch==1) ++view->luid;
    if (mismatch==2) ++view->generation;
    if (mismatch==3) view->instance_id[0]^=1;
    if (mismatch==4) view->mac[0]^=1;
    return TRUE;
}
/* Real RxAcquire/RxFinish/PauseComplete and Pause are extracted unchanged. */
#include "ownership_rx_pipeline_extracted.inc"
PMDL IoAllocateMdl(void *p,ULONG n,int secondary,int charge,void *irp)
{
    PMDL mdl=(PMDL)calloc(1,sizeof(*mdl)); (void)secondary;(void)charge;(void)irp;
    if(mdl) { mdl->bytes=p; mdl->length=n; } return mdl;
}
void IoFreeMdl(PMDL mdl) { free(mdl); }
void MmBuildMdlForNonPagedPool(PMDL mdl) { assert(mdl && mdl->bytes); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE pool,int context,int backfill,PMDL mdl,ULONG offset,ULONG length)
{
    (void)context;(void)backfill;(void)offset; assert(pool && mdl && length==60);
    return (PNET_BUFFER_LIST)calloc(1,sizeof(NET_BUFFER_LIST));
}
void NdisFreeNetBufferList(PNET_BUFFER_LIST list) { free(list); }
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE handle,PNET_BUFFER_LIST list,int port,ULONG count,ULONG flags)
{
    assert(handle==adapter && list && list->SourceHandle==handle && port==0 && count==1);
    assert(flags & NDIS_RECEIVE_FLAGS_RESOURCES);
    /* Hypothetical same-thread Pause while RX indication is on the stack. */
    assert(KvpPause(adapter,NULL)==NDIS_STATUS_PENDING);
}
VOID NdisMPauseComplete(NDIS_HANDLE handle)
{
    KVP_ADAPTER_CONTEXT *victim=(KVP_ADAPTER_CONTEXT *)handle;
    assert(victim==adapter && atomic_load(&irp_completed));
    assert(atomic_fetch_add(&completion_count,1)==0);
    /* Synthetic reentrant CLOSE/Halt after the IRP and all refs are released. */
    KvpSessionStateDestroy(&session);
    KvpFileBindingDestroy(&file);
    assert(KvpInstanceWithdrawAndDrain(&registry,&victim->instance_entry)==NDIS_STATUS_SUCCESS);
    KvpNdisQueueDestroy(victim->resources.tx);
    NdisFreeSpinLock(&victim->send_lock);
    free(victim); atomic_store(&freed,1);
}
static void *complete_ticket(void *arg)
{
    KvpAdapterCandidatePauseComplete((KVP_ADAPTER_PAUSE_TICKET_LAB *)arg); return NULL;
}
int main(void)
{
    KVP_SESSION_RESERVATION_LAB session_ref;
    KVP_ADAPTER_RX_REF_LAB rx={0};
    KVP_ADAPTER_PAUSE_TICKET_LAB ticket={0};
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, org[16]={2}, nonce[16]={3}, frame[60]={0};
    NET_BUFFER old_frame={.length=60,.data=frame,.next=NULL};
    ULONG64 deadline; int pool, i; pthread_t threads[12]; TEST_IRP irp={0};
    adapter=(KVP_ADAPTER_CONTEXT *)calloc(1,sizeof(*adapter)); assert(adapter);
    memcpy(adapter->instance_id,id,16); memcpy(adapter->current_mac,mac,6);
    adapter->miniport_handle=adapter; NdisAllocateSpinLock(&adapter->send_lock);
    adapter->sends_drained.signaled=1;
    adapter->resources.tx=KvpNdisQueueCreate(); assert(adapter->resources.tx);
    adapter->resources.rx_nbl_pool=&pool; adapter->resources.initialized=1;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&adapter->instance_entry);
    assert(KvpInstancePublishWithIdentity(&registry,&adapter->instance_entry,42,adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&adapter->instance_entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,adapter->instance_entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,adapter->instance_entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    ExInitializeRundownProtection(&dispatches); assert(ExAcquireRundownProtection(&dispatches));
    assert(KvpFileBindingBeginControl(&file));
    assert(KvpSessionStateReserve(&session,&session_ref)==NDIS_STATUS_SUCCESS);
    for (mismatch=1;mismatch<=4;++mismatch) assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    mismatch=0;
    adapter->instance_id[0]^=1;
    assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    adapter->instance_id[0]^=1;
    adapter->current_mac[5]^=1;
    assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    adapter->current_mac[5]^=1;
    adapter->resources.initialized=0;
    assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    adapter->resources.initialized=1;
    adapter->resources.rx_nbl_pool=NULL;
    assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    adapter->resources.rx_nbl_pool=&pool;
    adapter->miniport_handle=NULL;
    assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    adapter->miniport_handle=adapter;
    adapter->sends_active=~(ULONG)0-1;
    assert(!KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    adapter->sends_active=0;
    assert(KvpAdapterCandidateRxAcquire(&session_ref,&rx));
    assert(KvpNdisQueuePushNetBuffer(adapter->resources.tx,&old_frame)==NDIS_STATUS_SUCCESS);
    assert(KvpRxIndicateCopy(rx.miniport,rx.resources->rx_nbl_pool,frame,sizeof(frame))==NDIS_STATUS_SUCCESS);
    KvpSessionStateRelease(&session_ref);
    {
        KVP_ADAPTER_PAUSE_TICKET_LAB occupied={.miniport=adapter};
        assert(KvpAdapterCandidateRxFinish(&rx,&occupied)==NDIS_STATUS_INVALID_DATA);
        assert(occupied.miniport==adapter && rx.instance!=NULL);
    }
    assert(KvpAdapterCandidateRxFinish(&rx,&ticket)==NDIS_STATUS_SUCCESS && ticket.miniport==adapter);
    assert(KvpAdapterCandidateRxFinish(&rx,&ticket)==NDIS_STATUS_INVALID_DATA && ticket.miniport==adapter);
    {
        KVP_ADAPTER_PAUSE_TICKET_LAB copied=ticket;
        KvpAdapterCandidatePauseComplete(&copied);
        assert(!atomic_load(&completion_count) && ticket.miniport==adapter);
    }
    assert(adapter->resources.tx->count==0);
    KvpFileBindingEndControl(&file);
    ExReleaseRundownProtection(&dispatches);
    /* Fake IRP completion: all file/session protections have already left. */
    assert(KvpFileBindingStop(&file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingReleaseClaim(&file)==NDIS_STATUS_SUCCESS);
    assert(!atomic_load(&completion_count));
    IoCompleteRequest(&irp);
    for(i=0;i<12;++i) assert(pthread_create(&threads[i],NULL,complete_ticket,&ticket)==0);
    for(i=0;i<12;++i) assert(pthread_join(threads[i],NULL)==0);
    assert(atomic_load(&completion_count)==1 && atomic_load(&freed));
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: RX copy, Pause reentry, IRP release and one atomic completion"); return 0;
}
