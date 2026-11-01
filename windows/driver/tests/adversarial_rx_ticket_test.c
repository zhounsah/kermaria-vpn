/* LAB_ONLY: real RX copy helper and extracted candidate lifetime functions,
 * compiled with fake NDIS. No actual IOCTL, adapter or NDIS callback occurs. */
#include "ndis_data_candidate_lab.h"
#include "ndis_receive_lab.h"
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define WORKERS 16
typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef struct { pthread_mutex_t lock; pthread_cond_t cond; int signaled; } KEVENT;
typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle; KVP_ADAPTER_RESOURCES resources; NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained; ULONG sends_active; BOOLEAN stopping,removed,pause_pending;
    UCHAR instance_id[16], current_mac[6];
    KVP_INSTANCE_ENTRY_LAB instance_entry;
} KVP_ADAPTER_CONTEXT;
#define Executive 0
#define KernelMode 0
#define TRUE 1
#define IO_NO_INCREMENT 0
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define RtlCompareMemory(a,b,n) (memcmp((a),(b),(n))==0 ? (n) : 0)
static KVP_ADAPTER_CONTEXT *adapter;
static KVP_INSTANCE_REGISTRY_LAB registry;
static atomic_int pins,indications,completions,irp_completed,session_released,file_released,freed;
static int allow_pin=1, indication_active, mismatch;
static int simulate_halt_drain, mock_irql;
static volatile sig_atomic_t halt_wait_entered;
int KeGetCurrentIrql(void) { return mock_irql; }
static void KeClearEvent(KEVENT *e) { pthread_mutex_lock(&e->lock); e->signaled=0; pthread_mutex_unlock(&e->lock); }
static void KeSetEvent(KEVENT *e,int i,int w) { (void)i;(void)w; pthread_mutex_lock(&e->lock); e->signaled=1; pthread_cond_broadcast(&e->cond); pthread_mutex_unlock(&e->lock); }
static void KeWaitForSingleObject(KEVENT *e,int r,int m,int a,void *t)
{ (void)r;(void)m;(void)a;(void)t; if(simulate_halt_drain) halt_wait_entered=1; pthread_mutex_lock(&e->lock); while(!e->signaled) pthread_cond_wait(&e->cond,&e->lock); pthread_mutex_unlock(&e->lock); }
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *entry,KVP_ADAPTER_DATA_VIEW_LAB *view)
{
    assert(entry==&adapter->instance_entry); view->resources=&adapter->resources; view->miniport=adapter->miniport_handle;
    view->luid=entry->luid; view->generation=entry->generation;
    memcpy(view->instance_id,entry->instance_id,16); memcpy(view->mac,entry->mac,6);
    if(mismatch==1) ++view->luid;
    if(mismatch==2) ++view->generation;
    if(mismatch==3) view->instance_id[0]^=1;
    if(mismatch==4) view->mac[5]^=1;
    return TRUE;
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquire(KVP_INSTANCE_REGISTRY_LAB *r,ULONG64 luid,ULONG64 generation)
{
    assert(r==&registry);
    if(!allow_pin || luid!=adapter->instance_entry.luid || generation!=adapter->instance_entry.generation) return NULL;
    atomic_fetch_add(&pins,1); return &adapter->instance_entry;
}
VOID KvpInstanceRelease(KVP_INSTANCE_ENTRY_LAB *entry)
{ assert(entry==&adapter->instance_entry && atomic_fetch_sub(&pins,1)>0); }
VOID KvpDataCandidateStopByInstance(KVP_INSTANCE_ENTRY_LAB *entry) { assert(entry==&adapter->instance_entry); }
static void *InterlockedExchangePointer(void *volatile *pointer,void *value)
{ return __atomic_exchange_n(pointer,value,__ATOMIC_SEQ_CST); }
static void NdisMPauseComplete(NDIS_HANDLE handle)
{
    KVP_ADAPTER_CONTEXT *victim=handle;
    assert(victim==adapter && atomic_load(&irp_completed) && atomic_load(&file_released) && atomic_load(&session_released));
    assert(atomic_load(&pins)==0 && victim->resources.tx->count==0);
    assert(atomic_fetch_add(&completions,1)==0);
    /* Fictitious reentrant Halt releases context at callback entry. */
    KvpNdisQueueDestroy(victim->resources.tx); free(victim); atomic_store(&freed,1);
}
NDIS_STATUS KvpPause(NDIS_HANDLE context,PNDIS_MINIPORT_PAUSE_PARAMETERS parameters);
static VOID KvpDrainSends(KVP_ADAPTER_CONTEXT *value);
PMDL IoAllocateMdl(void *address,ULONG length,int secondary,int charge,void *irp)
{ PMDL mdl=malloc(sizeof(*mdl)); (void)secondary;(void)charge;(void)irp; assert(mdl); mdl->bytes=address; mdl->length=length; return mdl; }
void IoFreeMdl(PMDL mdl) { assert(!indication_active); free(mdl); }
void MmBuildMdlForNonPagedPool(PMDL mdl) { assert(mdl); }
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE pool,int context_size,int backfill,PMDL mdl,ULONG offset,ULONG length)
{ PNET_BUFFER_LIST nbl=calloc(1,sizeof(*nbl)); (void)context_size;(void)backfill;(void)offset; assert(pool && mdl && mdl->length==length && nbl); return nbl; }
void NdisFreeNetBufferList(PNET_BUFFER_LIST nbl) { assert(!indication_active); free(nbl); }
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE handle,PNET_BUFFER_LIST nbl,int port,ULONG count,ULONG flags)
{
    assert(handle==adapter && nbl && nbl->SourceHandle==handle && port==0 && count==1);
    assert((flags & NDIS_RECEIVE_FLAGS_RESOURCES)!=0);
    indication_active=1; atomic_fetch_add(&indications,1);
    if(simulate_halt_drain) { KvpDrainSends(handle); return; }
    /* Hypothetical same-thread Pause during indication; actual NDIS ordering
     * is unknown and is not asserted by this test. */
    assert(KvpPause(handle,NULL)==NDIS_STATUS_PENDING);
    assert(atomic_load(&completions)==0); indication_active=0;
}
#include "adversarial_rx_ticket_extracted.inc"
static void *complete_worker(void *p) { KvpAdapterCandidatePauseComplete((KVP_ADAPTER_PAUSE_TICKET_LAB *)p); return NULL; }
static void child_timeout(int sig) { (void)sig; _exit(halt_wait_entered ? 90 : 91); }
static void setup_adapter(int *pool)
{
    adapter=calloc(1,sizeof(*adapter)); assert(adapter); adapter->miniport_handle=adapter;
    adapter->resources.tx=KvpNdisQueueCreate(); assert(adapter->resources.tx); adapter->resources.rx_nbl_pool=pool;
    adapter->resources.initialized=1;
    NdisAllocateSpinLock(&adapter->send_lock); pthread_mutex_init(&adapter->sends_drained.lock,NULL);
    pthread_cond_init(&adapter->sends_drained.cond,NULL); adapter->sends_drained.signaled=1;
    adapter->instance_entry.candidate_registry=&registry; adapter->instance_entry.luid=42;
    adapter->instance_entry.generation=7; adapter->instance_entry.adapter=adapter;
    adapter->instance_entry.has_identity=1; adapter->instance_entry.instance_id[0]=1;
    adapter->instance_entry.mac[0]=2; adapter->instance_entry.mac[5]=1;
    memcpy(adapter->instance_id,adapter->instance_entry.instance_id,16);
    memcpy(adapter->current_mac,adapter->instance_entry.mac,6);
}
int main(void)
{
    KVP_SESSION_STATE_LAB state; KVP_SESSION_RESERVATION_LAB session;
    KVP_ADAPTER_RX_REF_LAB reference={0},denied={0}; KVP_ADAPTER_PAUSE_TICKET_LAB ticket;
    KVP_ADAPTER_WORK_REF_LAB detached={0}, copied;
    KVP_INSTANCE_ENTRY_LAB *detached_pin;
    UCHAR frame[60]={42},queued_frame[60]={0x77}; NET_BUFFER queued_nb={60,queued_frame,NULL};
    pthread_t workers[WORKERS]; int i,pool,child_status; pid_t child;
    /* Hypothetical same-stack Halt drain from the indication. It is bounded
     * and does not establish that Windows can call Halt in this way. */
    child=fork(); assert(child>=0);
    if(child==0) {
        signal(SIGALRM,child_timeout); alarm(1); setup_adapter(&pool);
        session.session=&state; session.instance=&adapter->instance_entry;
        assert(KvpAdapterCandidateRxAcquire(&session,&reference)); simulate_halt_drain=1;
        (void)KvpRxIndicateCopy(adapter,&pool,frame,60); _exit(0);
    }
    assert(waitpid(child,&child_status,0)==child && WIFEXITED(child_status));
    assert(WEXITSTATUS(child_status)==90);
    puts("LAB_ONLY: Halt/drain fictif depuis indication RX bloque");
    setup_adapter(&pool); memset(&ticket,0,sizeof(ticket));
    detached_pin=KvpInstanceAcquire(&registry,42,7); assert(detached_pin && atomic_load(&pins)==1);
    allow_pin=0;
    assert(!KvpAdapterCandidateWorkAcquire(detached_pin,&detached) &&
           adapter->sends_active==0 && atomic_load(&pins)==1);
    allow_pin=1;
    adapter->miniport_handle=NULL;
    assert(!KvpAdapterCandidateWorkAcquire(detached_pin,&detached) &&
           adapter->sends_active==0 && atomic_load(&pins)==1);
    adapter->miniport_handle=adapter;
    for(mismatch=1;mismatch<=4;++mismatch)
        assert(!KvpAdapterCandidateWorkAcquire(detached_pin,&detached) &&
               adapter->sends_active==0 && atomic_load(&pins)==1);
    mismatch=0;
    assert(KvpAdapterCandidateWorkAcquire(detached_pin,&detached) &&
           detached.owner_address==&detached && adapter->sends_active==1 && atomic_load(&pins)==1);
    copied=detached;
    assert(KvpAdapterCandidateWorkFinish(&copied,&ticket)==NDIS_STATUS_INVALID_DATA);
    assert(KvpPause(adapter,NULL)==NDIS_STATUS_PENDING && atomic_load(&completions)==0);
    assert(!KvpAdapterCandidateWorkAcquire(detached_pin,&copied));
    assert(KvpAdapterCandidateWorkFinish(&detached,&ticket)==NDIS_STATUS_SUCCESS &&
           ticket.miniport==adapter && adapter->sends_active==0);
    assert(KvpAdapterCandidateWorkFinish(&detached,&ticket)==NDIS_STATUS_INVALID_DATA);
    KvpInstanceRelease(detached_pin);
    atomic_store(&session_released,1); atomic_store(&file_released,1); atomic_store(&irp_completed,1);
    KvpAdapterCandidatePauseComplete(&ticket);
    assert(atomic_load(&completions)==1 && atomic_load(&freed));
    atomic_store(&session_released,0); atomic_store(&file_released,0);
    atomic_store(&irp_completed,0); atomic_store(&completions,0); atomic_store(&freed,0);
    setup_adapter(&pool); memset(&ticket,0,sizeof(ticket));
    session.session=&state; session.instance=&adapter->instance_entry;
    allow_pin=0; assert(!KvpAdapterCandidateRxAcquire(&session,&denied) && !atomic_load(&pins)); allow_pin=1;
    for(mismatch=1;mismatch<=4;++mismatch) assert(!KvpAdapterCandidateRxAcquire(&session,&denied) && !atomic_load(&pins));
    mismatch=0;
    adapter->sends_active=~(ULONG)0-1; assert(!KvpAdapterCandidateRxAcquire(&session,&denied) && !atomic_load(&pins)); adapter->sends_active=0;
    assert(KvpRxIndicateCopy(adapter,&pool,frame,59)==NDIS_STATUS_INVALID_LENGTH);
    assert(KvpRxIndicateCopy(adapter,&pool,frame,1519)==NDIS_STATUS_INVALID_LENGTH);
    assert(KvpNdisQueuePushNetBuffer(adapter->resources.tx,&queued_nb)==NDIS_STATUS_SUCCESS);
    assert(KvpAdapterCandidateRxAcquire(&session,&reference) && atomic_load(&pins)==1);
    assert(!KvpAdapterCandidateRxAcquire(&session,&reference) && atomic_load(&pins)==1 &&
           reference.instance==&adapter->instance_entry);
    assert(KvpRxIndicateCopy(adapter,&pool,frame,60)==NDIS_STATUS_SUCCESS && atomic_load(&indications)==1);
    assert(adapter->resources.tx->count==1);
    assert(KvpAdapterCandidateRxFinish(&reference,&ticket)==NDIS_STATUS_SUCCESS && ticket.miniport==adapter);
    assert(!atomic_load(&pins) && !atomic_load(&completions) && adapter->resources.tx->count==0);
    /* A duplicate invalid finish must not erase the previously issued ticket. */
    assert(KvpAdapterCandidateRxFinish(&reference,&ticket)==NDIS_STATUS_INVALID_DATA && ticket.miniport==adapter);
    /* These flags model caller work, not actual IRP or FILE_OBJECT cleanup. */
    atomic_store(&session_released,1); atomic_store(&file_released,1); atomic_store(&irp_completed,1);
    mock_irql=DISPATCH_LEVEL+1;
    KvpAdapterCandidatePauseComplete(&ticket);
    assert(ticket.miniport==adapter && atomic_load(&completions)==0);
    mock_irql=0;
    for(i=0;i<WORKERS;++i) assert(pthread_create(&workers[i],NULL,complete_worker,&ticket)==0);
    for(i=0;i<WORKERS;++i) assert(pthread_join(workers[i],NULL)==0);
    assert(atomic_load(&completions)==1 && atomic_load(&freed));
    KvpAdapterCandidatePauseComplete(&ticket); assert(atomic_load(&completions)==1);
    puts("LAB_ONLY: RX RESOURCES, Pause reentrante et ticket unique avec contexte libere simules"); return 0;
}
