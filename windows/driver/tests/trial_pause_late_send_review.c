/* LAB_ONLY diagnostic. Actual extracted miniport functions, synthetic NDIS.
 * Unlike earlier tests, the late send is suspended BEFORE SendComplete while
 * the last link reference drains AFTER MiniportPause has returned PENDING.
 * The adapter is deliberately kept alive: no Windows UAF is claimed. */
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef void VOID;
typedef void *PVOID, *NDIS_HANDLE, *PNDIS_MINIPORT_PAUSE_PARAMETERS;
typedef uint32_t ULONG;
typedef unsigned char BOOLEAN;
typedef int NDIS_STATUS, NDIS_PORT_NUMBER;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { int signaled; } KEVENT;
typedef struct { int unused; } KVP_NDIS_QUEUE;
typedef struct { KVP_NDIS_QUEUE *tx; int oid; } RESOURCES;
typedef struct NB { struct NB *next; } NET_BUFFER, *PNET_BUFFER;
typedef struct NBL { PNET_BUFFER first; struct NBL *next; NDIS_STATUS status; }
    NET_BUFFER_LIST, *PNET_BUFFER_LIST;
typedef struct { PVOID instance, session; } KVP_SESSION_RESERVATION_LAB;
typedef struct { int unused; } KVP_LINK_TUPLE_TRIAL_LAB;
typedef struct { RESOURCES *resources; KVP_LINK_TUPLE_TRIAL_LAB tuple; uint64_t number; } KVP_TRIAL_EFFECT_LAB;
typedef struct { RESOURCES *resources; NDIS_HANDLE miniport; } KVP_ADAPTER_DATA_VIEW_LAB;
typedef struct { PVOID owner_address, adapter, resources; NDIS_HANDLE miniport; }
    KVP_ADAPTER_WORK_REF_LAB;
typedef struct { PVOID owner_address; NDIS_HANDLE miniport; } KVP_ADAPTER_PAUSE_TICKET_LAB;
typedef struct {
    NDIS_HANDLE miniport_handle;
    RESOURCES resources;
    NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained;
    ULONG sends_active;
    BOOLEAN stopping, removed, pause_pending;
    int instance_entry, trial_link_owner;
    KVP_ADAPTER_WORK_REF_LAB trial_pause_ref;
    NDIS_HANDLE trial_pause_workitem, trial_pause_miniport;
} KVP_ADAPTER_CONTEXT;
typedef VOID NDIS_IO_WORKITEM_FUNCTION(PVOID, NDIS_HANDLE);
#define TRUE 1
#define FALSE 0
#define _Use_decl_annotations_
#define DISPATCH_LEVEL 2
#define IO_NO_INCREMENT 0
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_PENDING 1
#define NDIS_STATUS_INVALID_DATA 2
#define NDIS_STATUS_PAUSED 3
#define NDIS_STATUS_NOT_ACCEPTED 4
#define NDIS_STATUS_RESOURCES 5
#define NDIS_STATUS_INVALID_LENGTH 6
#define NDIS_STATUS_FAILURE 7
#define POOL_FLAG_NON_PAGED 1
#define KVP_TRIAL_EFFECT_TAG 1
#define KVP_LINK_EFFECT_TX_TRIAL 1
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define NET_BUFFER_LIST_NEXT_NBL(p) ((p)->next)
#define NET_BUFFER_LIST_FIRST_NB(p) ((p)->first)
#define NET_BUFFER_NEXT_NB(p) ((p)->next)
#define NET_BUFFER_LIST_STATUS(p) ((p)->status)

static KVP_ADAPTER_CONTEXT adapter;
static pthread_mutex_t schedule_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t schedule_cond = PTHREAD_COND_INITIALIZER;
static _Thread_local int late_sender;
static int stopped_before_completion, resume_sender;
static int pause_completions, send_completions, queue_clears, workitem_frees;
static VOID (*link_drained)(PVOID);
static PVOID link_context, queued_context;
static NDIS_IO_WORKITEM_FUNCTION *queued_callback;
static NDIS_HANDLE queued_item;
static int KeGetCurrentIrql(void) { return 0; }
static void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p)
{ assert(pthread_mutex_lock(p) == 0); }
static void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p)
{
    assert(pthread_mutex_unlock(p) == 0);
    if (late_sender && p == &adapter.send_lock) {
        assert(pthread_mutex_lock(&schedule_lock) == 0);
        stopped_before_completion = 1;
        assert(pthread_cond_broadcast(&schedule_cond) == 0);
        while (!resume_sender)
            assert(pthread_cond_wait(&schedule_cond, &schedule_lock) == 0);
        assert(pthread_mutex_unlock(&schedule_lock) == 0);
    }
}
static void KeClearEvent(KEVENT *e) { e->signaled = 0; }
static void KeSetEvent(KEVENT *e, int i, int w)
{ (void)i; (void)w; e->signaled = 1; }
static void KvpNdisQueueClear(KVP_NDIS_QUEUE *q) { assert(q); ++queue_clears; }
static void KvpDataCandidateStopByInstance(int *p) { assert(p); }
static int KvpLinkOwnerTrialBeginPause(int *p, VOID (*fn)(PVOID), PVOID context)
{ assert(p && !link_drained); link_drained = fn; link_context = context; return 1; }
static void NdisFreeIoWorkItem(NDIS_HANDLE h) { assert(h); ++workitem_frees; }
static void NdisQueueIoWorkItem(NDIS_HANDLE h, NDIS_IO_WORKITEM_FUNCTION *fn, PVOID p)
{ assert(h && !queued_callback); queued_item = h; queued_callback = fn; queued_context = p; }
static void NdisMPauseComplete(NDIS_HANDLE h)
{ assert(h == &adapter && !pause_completions); ++pause_completions; }
static void KvpNdisRejectSendChain(PNET_BUFFER_LIST p)
{ for (; p; p = p->next) p->status = NDIS_STATUS_PAUSED; }
static void KvpOidRecordTxDiscard(int *oid) { ++*oid; }
static BOOLEAN KvpDataCandidateTxAcquire(int *p, KVP_SESSION_RESERVATION_LAB *r)
{ (void)p; (void)r; assert(!"Late rejected TX must not acquire a session"); return FALSE; }
static BOOLEAN KvpAdapterCandidateResolve(PVOID p, KVP_ADAPTER_DATA_VIEW_LAB *v)
{ (void)p; (void)v; assert(0); return FALSE; }
static VOID KvpDataCandidateTxRelease(KVP_SESSION_RESERVATION_LAB *r)
{ (void)r; assert(0); }
static NDIS_STATUS KvpNdisQueuePushNblTrial(KVP_NDIS_QUEUE *q,PNET_BUFFER_LIST p,const KVP_LINK_TUPLE_TRIAL_LAB *t,uint64_t n)
{ (void)q; (void)p; (void)t; (void)n; assert(0); return NDIS_STATUS_FAILURE; }
static void *ExAllocatePool2(int f,size_t n,int t) { (void)f;(void)n;(void)t; assert(0); return NULL; }
static void ExFreePoolWithTag(void *p,int t) { (void)p;(void)t; assert(0); }
static BOOLEAN KvpDataCandidateEffectAcquireTrial(PVOID s,PVOID e,ULONG k,KVP_TRIAL_EFFECT_LAB *r)
{ (void)s;(void)e;(void)k;(void)r; assert(0); return FALSE; }
static BOOLEAN KvpDataCandidateEffectCurrentTrial(KVP_TRIAL_EFFECT_LAB *r)
{ (void)r; assert(0); return FALSE; }
static NDIS_STATUS KvpDriverTrialEffectDispose(KVP_TRIAL_EFFECT_LAB *r)
{ (void)r; assert(0); return NDIS_STATUS_FAILURE; }
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE h, PNET_BUFFER_LIST p, ULONG flags)
{
    assert(h == &adapter && p && flags == 0 && p->status == NDIS_STATUS_PAUSED);
    assert(pause_completions == 1 && adapter.resources.oid == 1);
    ++send_completions;
}
#include "trial_pause_late_send_extracted.inc"
static void *send_late(void *unused)
{
    NET_BUFFER nb = {0};
    NET_BUFFER_LIST nbl = {&nb, NULL, 0};
    (void)unused; late_sender = 1;
    KvpSend(&adapter, &nbl, 0, 0);
    return NULL;
}
int main(void)
{
    KVP_NDIS_QUEUE queue = {0};
    pthread_t sender;
    assert(pthread_mutex_init(&adapter.send_lock, NULL) == 0);
    adapter.miniport_handle = &adapter;
    adapter.resources.tx = &queue;
    adapter.trial_pause_workitem = &queue;
    /* The synthetic owner has a link callback outstanding, but no active
     * link or authorization is injected and no data admission is opened. */
    assert(KvpPause(&adapter, NULL) == NDIS_STATUS_PENDING);
    assert(adapter.sends_active == 1 && adapter.pause_pending && link_drained);
    assert(pthread_create(&sender, NULL, send_late, NULL) == 0);
    assert(pthread_mutex_lock(&schedule_lock) == 0);
    while (!stopped_before_completion)
        assert(pthread_cond_wait(&schedule_cond, &schedule_lock) == 0);
    assert(adapter.sends_active == 1 && !send_completions && !adapter.resources.oid);
    assert(pthread_mutex_unlock(&schedule_lock) == 0);

    link_drained(link_context);
    assert(!adapter.sends_active && !adapter.pause_pending && queued_callback);
    assert(queue_clears == 1 && !pause_completions && !send_completions);
    queued_callback(queued_context, queued_item);
    assert(pause_completions == 1 && !send_completions && workitem_frees == 1);
    puts("OBSERVED LAB_ONLY: PauseComplete=1, late SendComplete=0, OID access still pending");

    /* Keep storage alive. Whether Windows permits a destructive Halt before
     * this callback returns requires a separate real NDIS contract proof. */
    assert(pthread_mutex_lock(&schedule_lock) == 0);
    resume_sender = 1;
    assert(pthread_cond_broadcast(&schedule_cond) == 0);
    assert(pthread_mutex_unlock(&schedule_lock) == 0);
    assert(pthread_join(sender, NULL) == 0);
    assert(send_completions == 1 && adapter.resources.oid == 1 && !adapter.sends_active);
    assert(pthread_mutex_destroy(&adapter.send_lock) == 0);
    assert(pthread_cond_destroy(&schedule_cond) == 0);
    assert(pthread_mutex_destroy(&schedule_lock) == 0);
    puts("LAB_ONLY: late TX rejected once; adapter kept alive; Windows scheduling NOT TESTED");
    return 0;
}
